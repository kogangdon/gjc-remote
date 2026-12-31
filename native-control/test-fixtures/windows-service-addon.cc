// Private adapter for the production Windows service functions over one in-memory
// service. Every service manager call of the product is replaced below, so it never
// reaches the real service manager. The test refuses to load a build that still
// names one of them. It is never built into the product.
#ifndef _WIN32
#error Windows service fixture requires Windows
#endif
#ifndef NAPI_VERSION
#define NAPI_VERSION 8
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <node_api.h>
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <tlhelp32.h>
#include <algorithm>
#include <cstring>
#include <string>
#include <vector>

namespace {

struct FakeService {
  std::wstring binary, account, display, description;
  DWORD start_type = SERVICE_DISABLED;
  DWORD preshutdown = 10000;  // The default since Windows build 15063.
  DWORD reset_period = 0;
  std::vector<SC_ACTION> actions;
  BOOL non_crash = FALSE;
  DWORD state = SERVICE_STOPPED;
  DWORD pid = 0;
  std::vector<uint8_t> security;  // Self-relative owner and DACL.
  // What the next stop request does, and the states that later queries then see.
  DWORD stop_error = 0;
  DWORD stop_pid = 0;
  bool stop_changes_config = false;
  std::vector<DWORD> states_after_stop;
  // One refused or silently ignored ChangeServiceConfig2W level.
  DWORD refuse_level = 0;
  DWORD ignore_level = 0;
  DWORD keep_reset_period = 0;  // Failure actions are replaced, their reset period is not.
  unsigned stops = 0;
};
FakeService fake;
// The accounts that the lookups know: one local user per role and the system. As
// reported for the real lookup, the ".\user" form is not resolved.
const std::wstring fakeComputer = L"FIXTUREPC";
struct FakeAccount { const wchar_t* sid; std::wstring domain; std::wstring user; };
const FakeAccount fakeAccounts[] = {
  {L"S-1-5-21-1-2-3-1001", fakeComputer, L"gjc-management"},
  {L"S-1-5-21-1-2-3-1002", fakeComputer, L"gjc-bot-svc"},
  {L"S-1-5-21-1-2-3-1003", fakeComputer, L"gjc-recovery"},
  {L"S-1-5-21-1-2-3-1004", fakeComputer, L"gjc-daemon-svc"},
  {L"S-1-5-18", L"NT AUTHORITY", L"SYSTEM"},
};

SC_HANDLE FakeHandle() { return reinterpret_cast<SC_HANDLE>(&fake); }
BOOL Refuse(DWORD error) { SetLastError(error); return FALSE; }

// Copies `text` behind the structure at `buffer` and returns its address there.
LPWSTR Place(LPBYTE buffer, size_t* offset, const std::wstring& text) {
  auto* target = reinterpret_cast<LPWSTR>(buffer + *offset);
  std::memcpy(target, text.c_str(), (text.size() + 1) * sizeof(wchar_t));
  *offset += (text.size() + 1) * sizeof(wchar_t);
  return target;
}
size_t Units(const std::wstring& text) { return (text.size() + 1) * sizeof(wchar_t); }

SC_HANDLE WINAPI FakeOpenManager(LPCWSTR, LPCWSTR, DWORD) { SetLastError(ERROR_ACCESS_DENIED); return nullptr; }
SC_HANDLE WINAPI FakeOpenService(SC_HANDLE, LPCWSTR, DWORD) { SetLastError(ERROR_ACCESS_DENIED); return nullptr; }
SC_HANDLE WINAPI FakeCreateService(SC_HANDLE, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD, DWORD,
    LPCWSTR, LPCWSTR, LPDWORD, LPCWSTR, LPCWSTR, LPCWSTR) { SetLastError(ERROR_ACCESS_DENIED); return nullptr; }
BOOL WINAPI FakeStartService(SC_HANDLE, DWORD, LPCWSTR*) { return Refuse(ERROR_ACCESS_DENIED); }
BOOL WINAPI FakeDeleteService(SC_HANDLE) { return Refuse(ERROR_ACCESS_DENIED); }
BOOL WINAPI FakeCloseHandle(SC_HANDLE) { return TRUE; }

BOOL WINAPI FakeQueryConfig(SC_HANDLE, LPQUERY_SERVICE_CONFIGW config, DWORD size, LPDWORD needed) {
  const std::wstring none;
  const size_t required = sizeof(QUERY_SERVICE_CONFIGW) + Units(fake.binary) + Units(none) +
      2 * sizeof(wchar_t) + Units(fake.account) + Units(fake.display);
  *needed = static_cast<DWORD>(required);
  if (size < required) return Refuse(ERROR_INSUFFICIENT_BUFFER);
  auto* buffer = reinterpret_cast<LPBYTE>(config);
  std::memset(buffer, 0, size);
  size_t offset = sizeof(QUERY_SERVICE_CONFIGW);
  config->dwServiceType = SERVICE_WIN32_OWN_PROCESS;
  config->dwStartType = fake.start_type;
  config->dwErrorControl = SERVICE_ERROR_NORMAL;
  config->lpBinaryPathName = Place(buffer, &offset, fake.binary);
  config->lpLoadOrderGroup = Place(buffer, &offset, none);
  config->lpDependencies = reinterpret_cast<LPWSTR>(buffer + offset);
  offset += 2 * sizeof(wchar_t);
  config->lpServiceStartName = Place(buffer, &offset, fake.account);
  config->lpDisplayName = Place(buffer, &offset, fake.display);
  return TRUE;
}

template <typename T>
BOOL Answer(const T& value, LPBYTE buffer, DWORD size, LPDWORD needed) {
  *needed = sizeof(T);
  if (size < sizeof(T)) return Refuse(ERROR_INSUFFICIENT_BUFFER);
  std::memcpy(buffer, &value, sizeof(T));
  return TRUE;
}

BOOL WINAPI FakeQueryConfig2(SC_HANDLE, DWORD level, LPBYTE buffer, DWORD size, LPDWORD needed) {
  if (level == SERVICE_CONFIG_DESCRIPTION) {
    const size_t required = sizeof(SERVICE_DESCRIPTIONW) + Units(fake.description);
    *needed = static_cast<DWORD>(required);
    if (size < required) return Refuse(ERROR_INSUFFICIENT_BUFFER);
    size_t offset = sizeof(SERVICE_DESCRIPTIONW);
    reinterpret_cast<SERVICE_DESCRIPTIONW*>(buffer)->lpDescription =
        fake.description.empty() ? nullptr : Place(buffer, &offset, fake.description);
    return TRUE;
  }
  if (level == SERVICE_CONFIG_FAILURE_ACTIONS) {
    const size_t required = sizeof(SERVICE_FAILURE_ACTIONSW) + fake.actions.size() * sizeof(SC_ACTION);
    *needed = static_cast<DWORD>(required);
    if (size < required) return Refuse(ERROR_INSUFFICIENT_BUFFER);
    auto* value = reinterpret_cast<SERVICE_FAILURE_ACTIONSW*>(buffer);
    std::memset(buffer, 0, required);
    value->dwResetPeriod = fake.reset_period;
    value->cActions = static_cast<DWORD>(fake.actions.size());
    if (!fake.actions.empty()) {
      value->lpsaActions = reinterpret_cast<SC_ACTION*>(buffer + sizeof(SERVICE_FAILURE_ACTIONSW));
      std::memcpy(value->lpsaActions, fake.actions.data(), fake.actions.size() * sizeof(SC_ACTION));
    }
    return TRUE;
  }
  if (level == SERVICE_CONFIG_DELAYED_AUTO_START_INFO) return Answer(SERVICE_DELAYED_AUTO_START_INFO{FALSE}, buffer, size, needed);
  if (level == SERVICE_CONFIG_FAILURE_ACTIONS_FLAG) return Answer(SERVICE_FAILURE_ACTIONS_FLAG{fake.non_crash}, buffer, size, needed);
  if (level == SERVICE_CONFIG_SERVICE_SID_INFO) return Answer(SERVICE_SID_INFO{SERVICE_SID_TYPE_NONE}, buffer, size, needed);
  if (level == SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO) return Answer(SERVICE_REQUIRED_PRIVILEGES_INFOW{nullptr}, buffer, size, needed);
  if (level == SERVICE_CONFIG_TRIGGER_INFO) return Answer(SERVICE_TRIGGER_INFO{0, nullptr, nullptr}, buffer, size, needed);
  if (level == SERVICE_CONFIG_PRESHUTDOWN_INFO) return Answer(SERVICE_PRESHUTDOWN_INFO{fake.preshutdown}, buffer, size, needed);
  return Refuse(ERROR_INVALID_LEVEL);
}

BOOL WINAPI FakeQueryStatus(SC_HANDLE, SC_STATUS_TYPE, LPBYTE buffer, DWORD size, LPDWORD needed) {
  if (!fake.states_after_stop.empty()) {
    fake.state = fake.states_after_stop.front();
    fake.states_after_stop.erase(fake.states_after_stop.begin());
    if (fake.state == SERVICE_STOPPED) fake.pid = 0;
  }
  SERVICE_STATUS_PROCESS status{};
  status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
  status.dwCurrentState = fake.state;
  status.dwProcessId = fake.pid;
  return Answer(status, buffer, size, needed);
}

BOOL WINAPI FakeQuerySecurity(SC_HANDLE, SECURITY_INFORMATION, PSECURITY_DESCRIPTOR target, DWORD size, LPDWORD needed) {
  *needed = static_cast<DWORD>(fake.security.size());
  if (size < fake.security.size()) return Refuse(ERROR_INSUFFICIENT_BUFFER);
  std::memcpy(target, fake.security.data(), fake.security.size());
  return TRUE;
}

DWORD WINAPI FakeGetSecurity(HANDLE handle, SE_OBJECT_TYPE type, SECURITY_INFORMATION information,
    PSID* owner, PSID* group, PACL* dacl, PACL* sacl, PSECURITY_DESCRIPTOR* descriptor) {
  if (type != SE_SERVICE) return GetSecurityInfo(handle, type, information, owner, group, dacl, sacl, descriptor);
  auto* copy = LocalAlloc(LMEM_FIXED, fake.security.size());
  if (!copy) return ERROR_NOT_ENOUGH_MEMORY;
  std::memcpy(copy, fake.security.data(), fake.security.size());
  BOOL present = FALSE, defaulted = FALSE;
  if (!GetSecurityDescriptorOwner(copy, owner, &defaulted) ||
      !GetSecurityDescriptorDacl(copy, &present, dacl, &defaulted)) {
    LocalFree(copy);
    return ERROR_INVALID_SECURITY_DESCR;
  }
  *descriptor = copy;
  return ERROR_SUCCESS;
}

bool StoreSecurity(PSID owner, PACL dacl, bool is_protected) {
  SECURITY_DESCRIPTOR absolute{};
  DWORD required = 0;
  if (!InitializeSecurityDescriptor(&absolute, SECURITY_DESCRIPTOR_REVISION) ||
      !SetSecurityDescriptorOwner(&absolute, owner, FALSE) ||
      !SetSecurityDescriptorDacl(&absolute, TRUE, dacl, FALSE) ||
      (is_protected && !SetSecurityDescriptorControl(&absolute, SE_DACL_PROTECTED, SE_DACL_PROTECTED))) return false;
  MakeSelfRelativeSD(&absolute, nullptr, &required);
  fake.security.assign(required, 0);
  return MakeSelfRelativeSD(&absolute, fake.security.data(), &required) != FALSE;
}

DWORD WINAPI FakeSetSecurity(HANDLE handle, SE_OBJECT_TYPE type, SECURITY_INFORMATION information,
    PSID owner, PSID group, PACL dacl, PACL sacl) {
  if (type != SE_SERVICE) return SetSecurityInfo(handle, type, information, owner, group, dacl, sacl);
  return StoreSecurity(owner, dacl, (information & PROTECTED_DACL_SECURITY_INFORMATION) != 0)
      ? ERROR_SUCCESS : ERROR_INVALID_ACL;
}

BOOL WINAPI FakeChangeConfig(SC_HANDLE, DWORD, DWORD start_type, DWORD, LPCWSTR binary, LPCWSTR, LPDWORD,
    LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR) {
  if (start_type != SERVICE_NO_CHANGE) fake.start_type = start_type;
  if (binary) fake.binary = binary;
  return TRUE;
}

BOOL WINAPI FakeChangeConfig2(SC_HANDLE, DWORD level, LPVOID information) {
  if (level == fake.refuse_level) return Refuse(ERROR_ACCESS_DENIED);
  if (level == fake.ignore_level) return TRUE;
  if (level == SERVICE_CONFIG_DESCRIPTION) {
    fake.description = static_cast<SERVICE_DESCRIPTIONW*>(information)->lpDescription;
  } else if (level == SERVICE_CONFIG_PRESHUTDOWN_INFO) {
    fake.preshutdown = static_cast<SERVICE_PRESHUTDOWN_INFO*>(information)->dwPreshutdownTimeout;
  } else if (level == SERVICE_CONFIG_FAILURE_ACTIONS) {
    // Microsoft: without an array pointer, count and reset period are ignored.
    const auto* value = static_cast<SERVICE_FAILURE_ACTIONSW*>(information);
    if (value->lpsaActions) {
      if (!fake.keep_reset_period) fake.reset_period = value->dwResetPeriod;
      fake.actions.assign(value->lpsaActions, value->lpsaActions + value->cActions);
    }
  } else if (level == SERVICE_CONFIG_FAILURE_ACTIONS_FLAG) {
    fake.non_crash = static_cast<SERVICE_FAILURE_ACTIONS_FLAG*>(information)->fFailureActionsOnNonCrashFailures;
  } else {
    return Refuse(ERROR_INVALID_LEVEL);
  }
  return TRUE;
}

BOOL WINAPI FakeControl(SC_HANDLE, DWORD control, LPSERVICE_STATUS) {
  if (control != SERVICE_CONTROL_STOP) return Refuse(ERROR_INVALID_SERVICE_CONTROL);
  ++fake.stops;
  if (fake.stop_error != 0) return Refuse(fake.stop_error);
  if (fake.stop_pid != 0) fake.pid = fake.stop_pid;
  if (fake.stop_changes_config) fake.start_type = SERVICE_AUTO_START;
  return TRUE;
}

BOOL WINAPI FakeComputerName(LPWSTR buffer, LPDWORD units) {
  if (*units <= fakeComputer.size()) { *units = static_cast<DWORD>(fakeComputer.size() + 1); return Refuse(ERROR_BUFFER_OVERFLOW); }
  std::memcpy(buffer, fakeComputer.c_str(), Units(fakeComputer));
  *units = static_cast<DWORD>(fakeComputer.size());
  return TRUE;
}

BOOL WINAPI FakeLookupName(LPCWSTR, LPCWSTR account, PSID target, LPDWORD bytes, LPWSTR domain, LPDWORD domain_units, PSID_NAME_USE use) {
  const FakeAccount* found = nullptr;
  for (const auto& entry : fakeAccounts) {
    if (_wcsicmp(account, (entry.domain + L"\\" + entry.user).c_str()) == 0) found = &entry;
  }
  PSID known = nullptr;
  if (!found) return Refuse(ERROR_NONE_MAPPED);
  if (!ConvertStringSidToSidW(found->sid, &known)) return FALSE;
  const DWORD length = GetLengthSid(known);
  const DWORD domain_length = static_cast<DWORD>(found->domain.size() + 1);
  const bool fits = target && *bytes >= length && domain && *domain_units >= domain_length;
  if (fits) {
    std::memcpy(target, known, length);
    std::memcpy(domain, found->domain.c_str(), Units(found->domain));
  }
  *bytes = length;
  *domain_units = fits ? domain_length - 1 : domain_length;
  *use = SidTypeUser;
  LocalFree(known);
  return fits ? TRUE : Refuse(ERROR_INSUFFICIENT_BUFFER);
}

BOOL WINAPI FakeLookupSid(LPCWSTR, PSID sid, LPWSTR name, LPDWORD name_units, LPWSTR domain, LPDWORD domain_units, PSID_NAME_USE use) {
  const FakeAccount* found = nullptr;
  for (const auto& entry : fakeAccounts) {
    PSID known = nullptr;
    if (!ConvertStringSidToSidW(entry.sid, &known)) return FALSE;
    if (EqualSid(sid, known)) found = &entry;
    LocalFree(known);
  }
  // The account that runs the test is a real one. It is needed as the acting role.
  if (!found) return LookupAccountSidW(nullptr, sid, name, name_units, domain, domain_units, use);
  const DWORD name_length = static_cast<DWORD>(found->user.size() + 1);
  const DWORD domain_length = static_cast<DWORD>(found->domain.size() + 1);
  *use = SidTypeUser;
  if (!name || *name_units < name_length || !domain || *domain_units < domain_length) {
    *name_units = name_length;
    *domain_units = domain_length;
    return Refuse(ERROR_INSUFFICIENT_BUFFER);
  }
  std::memcpy(name, found->user.c_str(), Units(found->user));
  std::memcpy(domain, found->domain.c_str(), Units(found->domain));
  *name_units = name_length - 1;
  *domain_units = domain_length - 1;
  return TRUE;
}

// One change of a file at an exact moment: directly before or after an open for which the
// product borrows a privilege. `skip` such opens pass first. An empty list removes the file.
struct ArmedChange {
  HANDLE file = INVALID_HANDLE_VALUE;
  bool after = false;
  unsigned skip = 0;
  SECURITY_INFORMATION information = 0;
  std::vector<BYTE> list;
} armed;
void RunArmed(bool after) {
  if (armed.file == INVALID_HANDLE_VALUE || armed.after != after) return;
  if (armed.skip > 0) {
    --armed.skip;
    return;
  }
  if (armed.list.empty()) {
    FILE_DISPOSITION_INFO disposition{TRUE};
    SetFileInformationByHandle(armed.file, FileDispositionInfo, &disposition, sizeof(disposition));
  } else {
    SetKernelObjectSecurity(armed.file, armed.information, armed.list.data());
  }
  CloseHandle(armed.file);
  armed.file = INVALID_HANDLE_VALUE;
}
BOOL WINAPI FakeSetThreadToken(PHANDLE thread, HANDLE token) {
  if (token) RunArmed(false);
  return SetThreadToken(thread, token);
}

// Lets the end of a borrowed privilege fail this many times.
unsigned revert_failures = 0;
BOOL WINAPI FakeRevertToSelf() {
  if (revert_failures == 0) {
    const BOOL reverted = RevertToSelf();
    RunArmed(true);
    return reverted;
  }
  --revert_failures;
  return Refuse(ERROR_ACCESS_DENIED);
}

// One process that the process list reports with another parent, as after a reused ID.
DWORD pretended_pid = 0;
DWORD pretended_parent = 0;
BOOL PretendParent(BOOL found, LPPROCESSENTRY32W entry) {
  if (found && pretended_pid != 0 && entry->th32ProcessID == pretended_pid) entry->th32ParentProcessID = pretended_parent;
  return found;
}
BOOL WINAPI FakeProcessFirst(HANDLE snapshot, LPPROCESSENTRY32W entry) { return PretendParent(Process32FirstW(snapshot, entry), entry); }
BOOL WINAPI FakeProcessNext(HANDLE snapshot, LPPROCESSENTRY32W entry) { return PretendParent(Process32NextW(snapshot, entry), entry); }

}  // namespace

#define Process32FirstW FakeProcessFirst
#define Process32NextW FakeProcessNext
#define RevertToSelf FakeRevertToSelf
#define SetThreadToken FakeSetThreadToken
#define OpenSCManagerW FakeOpenManager
#define OpenServiceW FakeOpenService
#define CreateServiceW FakeCreateService
#define StartServiceW FakeStartService
#define DeleteService FakeDeleteService
#define ControlService FakeControl
#define QueryServiceConfigW FakeQueryConfig
#define QueryServiceConfig2W FakeQueryConfig2
#define QueryServiceStatusEx FakeQueryStatus
#define QueryServiceObjectSecurity FakeQuerySecurity
#define ChangeServiceConfigW FakeChangeConfig
#define ChangeServiceConfig2W FakeChangeConfig2
#define GetSecurityInfo FakeGetSecurity
#define SetSecurityInfo FakeSetSecurity
#define GetComputerNameW FakeComputerName
#define LookupAccountNameW FakeLookupName
#define LookupAccountSidW FakeLookupSid
// The product also has a Node function with this name. Both are overloads of the
// replacement, so its own references and the service manager calls still resolve.
#define CloseServiceHandle FakeCloseHandle
#pragma push_macro("NAPI_MODULE")
#undef NAPI_MODULE
#define NAPI_MODULE(module, initializer)
#include "../src/addon.cc"
#pragma pop_macro("NAPI_MODULE")

namespace {

bool FixtureNumber(napi_env env, napi_value object, const char* name, DWORD* result) {
  napi_value value;
  uint32_t number = 0;
  bool present = false;
  if (napi_has_named_property(env, object, name, &present) != napi_ok || !present) return true;
  if (napi_get_named_property(env, object, name, &value) != napi_ok ||
      napi_get_value_uint32(env, value, &number) != napi_ok) return false;
  *result = number;
  return true;
}

// reset(roles, accountName): a service as CreateServiceW leaves it, and its handle.
napi_value ResetFakeService(napi_env env, napi_callback_info info) {
  napi_value args[2];
  InventoryRoles roles{};
  std::string account;
  if (!InventoryArgs(env, info, 2, args) || !InventoryRolesArg(env, args[0], &roles) ||
      !InventoryString(env, args[1], &account)) {
    Throw(env, "ERR_SERVICE_FIXTURE", "invalid fixture service");
    return nullptr;
  }
  fake = FakeService();
  fake.binary = L"C:\\fixture\\shawl.exe run --name GJCRemoteBot";
  fake.account = Wide(account);
  fake.display = L"GJCRemoteBot";
  // Before protection the DACL is not the product's: one entry, not protected.
  PSID owner = nullptr;
  std::vector<uint8_t> acl(256);
  auto* dacl = reinterpret_cast<PACL>(acl.data());
  const bool stored = ConvertStringSidToSidW(L"S-1-5-32-544", &owner) &&
      InitializeAcl(dacl, static_cast<DWORD>(acl.size()), ACL_REVISION) &&
      AddAccessAllowedAce(dacl, ACL_REVISION, SERVICE_ALL_ACCESS, owner) &&
      StoreSecurity(owner, dacl, false);
  if (owner) LocalFree(owner);
  if (!stored) {
    Throw(env, "ERR_SERVICE_FIXTURE", "fixture security failed");
    return nullptr;
  }
  auto* handle = new Win32ServiceHandle();
  handle->manager = FakeHandle();
  handle->service = FakeHandle();
  handle->roles = roles;
  handle->service_role = "bot";
  handle->name = "GJCRemoteBot";
  handle->mutable_access = true;
  handle->created_unmarked = true;
  return WrapWin32ServiceHandle(env, handle);
}

// configure({ state, pid, stopError, stopPid, stopChangesConfig, refuseLevel, ignoreLevel, keepResetPeriod }, [states])
napi_value ConfigureFakeService(napi_env env, napi_callback_info info) {
  napi_value args[2];
  size_t count = 2;
  DWORD changes = 0;
  uint32_t length = 0;
  bool valid = napi_get_cb_info(env, info, &count, args, nullptr, nullptr) == napi_ok && count == 2 &&
      FixtureNumber(env, args[0], "state", &fake.state) && FixtureNumber(env, args[0], "pid", &fake.pid) &&
      FixtureNumber(env, args[0], "stopError", &fake.stop_error) && FixtureNumber(env, args[0], "stopPid", &fake.stop_pid) &&
      FixtureNumber(env, args[0], "stopChangesConfig", &changes) && FixtureNumber(env, args[0], "refuseLevel", &fake.refuse_level) &&
      FixtureNumber(env, args[0], "ignoreLevel", &fake.ignore_level) &&
      FixtureNumber(env, args[0], "keepResetPeriod", &fake.keep_reset_period) &&
      napi_get_array_length(env, args[1], &length) == napi_ok;
  fake.stop_changes_config = changes != 0;
  std::vector<DWORD> states;
  for (uint32_t index = 0; valid && index < length; ++index) {
    napi_value value;
    uint32_t state = 0;
    valid = napi_get_element(env, args[1], index, &value) == napi_ok && napi_get_value_uint32(env, value, &state) == napi_ok;
    states.push_back(state);
  }
  fake.states_after_stop = states;
  if (!valid) Throw(env, "ERR_SERVICE_FIXTURE", "invalid fixture configuration");
  return nullptr;
}

napi_value ReadFakeService(napi_env env, napi_callback_info) {
  napi_value result;
  napi_create_object(env, &result);
  ServiceSetString(env, result, "description", Utf8(fake.description));
  ServiceSetUint32(env, result, "stops", fake.stops);
  return result;
}

// plan(roles, applicationFingerprint, phase): the production planner for the fake launch.
napi_value PlanFakeService(napi_env env, napi_callback_info info) {
  napi_value args[3];
  InventoryRoles roles{};
  std::string application, phase;
  Win32ServiceLaunch launch;
  Win32ServiceSnapshot snapshot;
  launch.command_line = fake.binary;
  if (!InventoryArgs(env, info, 3, args) || !InventoryRolesArg(env, args[0], &roles) ||
      !InventoryString(env, args[1], &application) || !InventoryString(env, args[2], &phase) ||
      !BuildWin32PlannedServiceSnapshot("GJCRemoteBot", "bot", roles, launch, application, phase, &snapshot)) {
    Throw(env, "ERR_SERVICE_FIXTURE", "fixture plan failed");
    return nullptr;
  }
  return Win32ServiceResourceDescriptorValue(env, "GJCRemoteBot", "bot", snapshot);
}

// bootIdentity(bootTime, bias): two decimal strings, as the kernel reports them.
napi_value FixtureBootIdentity(napi_env env, napi_callback_info info) {
  napi_value args[2], result;
  std::string time, bias;
  uint64_t original = 0;
  if (!InventoryArgs(env, info, 2, args) || !InventoryString(env, args[0], &time) ||
      !InventoryString(env, args[1], &bias)) {
    Throw(env, "ERR_SERVICE_FIXTURE", "invalid fixture boot time");
    return nullptr;
  }
  if (windows_lineage::OriginalBootTime(std::stoll(time), std::stoull(bias), &original)) {
    const std::string identity = "win32:" + std::to_string(original);
    napi_create_string_utf8(env, identity.c_str(), identity.size(), &result);
  } else {
    napi_get_null(env, &result);
  }
  return result;
}

// The boot that a lineage scope compares with its binding.
napi_value FixtureLineageBootId(napi_env env, napi_callback_info) {
  napi_value result;
  const std::string identity = Utf8(windows_lineage::CurrentBootId());
  napi_create_string_utf8(env, identity.c_str(), identity.size(), &result);
  return result;
}

// The functions below work on real processes and files of the test itself.
napi_value FixtureFailure(napi_env env, const char* what) {
  Throw(env, "ERR_SERVICE_FIXTURE", what);
  return nullptr;
}

// privileges("read" | "disable" | "remove"): the state of this process and thread.
napi_value FixturePrivileges(napi_env env, napi_callback_info info) {
  napi_value args[1], result;
  std::string action;
  HANDLE token = nullptr;
  if (!InventoryArgs(env, info, 1, args) || !InventoryString(env, args[0], &action) ||
      !OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES, &token)) {
    return FixtureFailure(env, "process token");
  }
  napi_create_object(env, &result);
  for (const wchar_t* name : {kDebugPrivilege, kBackupPrivilege}) {
    TOKEN_PRIVILEGES change{};
    change.PrivilegeCount = 1;
    change.Privileges[0].Attributes = action == "remove" ? SE_PRIVILEGE_REMOVED : 0;
    DWORD attributes = 0;
    if (!LookupPrivilegeValueW(nullptr, name, &change.Privileges[0].Luid) ||
        (action != "read" && !AdjustTokenPrivileges(token, FALSE, &change, 0, nullptr, nullptr))) {
      CloseHandle(token);
      return FixtureFailure(env, "privilege");
    }
    const bool held = InventoryTokenPrivilegeAttributes(token, change.Privileges[0].Luid, &attributes);
    ServiceSetString(env, result, name == kDebugPrivilege ? "debug" : "backup",
        !held ? "absent" : (attributes & SE_PRIVILEGE_ENABLED) ? "enabled" : "disabled");
  }
  CloseHandle(token);
  HANDLE thread = nullptr;
  const bool impersonating = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &thread) ||
      GetLastError() != ERROR_NO_TOKEN;
  if (thread) CloseHandle(thread);
  std::string user;
  if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
    InventoryTokenUser(token, &user);
    CloseHandle(token);
  }
  ServiceSetString(env, result, "user", user);
  ServiceSetBoolean(env, result, "held", HoldsServicePrivileges());
  ServiceSetBoolean(env, result, "impersonating", impersonating);
  return result;
}

// failReverts(count): the next attempts to give a borrowed privilege back fail.
napi_value FixtureFailReverts(napi_env env, napi_callback_info info) {
  napi_value args[1];
  uint32_t count = 0;
  if (!InventoryArgs(env, info, 1, args) || !ServiceUint32(env, args[0], &count, 0, 10)) {
    return FixtureFailure(env, "count");
  }
  revert_failures = count;
  return nullptr;
}

// pretendParent(pid, parent): see FakeProcessNext. Two zeros end it.
napi_value FixturePretendParent(napi_env env, napi_callback_info info) {
  napi_value args[2];
  uint32_t pid = 0, parent = 0;
  if (!InventoryArgs(env, info, 2, args) || !ServiceUint32(env, args[0], &pid, 0, 0x7fffffffu) ||
      !ServiceUint32(env, args[1], &parent, 0, 0x7fffffffu)) return FixtureFailure(env, "parent");
  pretended_pid = pid;
  pretended_parent = parent;
  return nullptr;
}

HANDLE deleted_file = INVALID_HANDLE_VALUE;

// holdDeleted(path): the file is deleted, but its name stays until releaseDeleted().
napi_value FixtureHoldDeleted(napi_env env, napi_callback_info info) {
  napi_value args[1];
  std::string path;
  if (deleted_file != INVALID_HANDLE_VALUE || !InventoryArgs(env, info, 1, args) || !InventoryString(env, args[0], &path)) {
    return FixtureFailure(env, "deleted file");
  }
  deleted_file = CreateFileW(Wide(path).c_str(), DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
  FILE_DISPOSITION_INFO disposition{TRUE};
  return deleted_file != INVALID_HANDLE_VALUE &&
      SetFileInformationByHandle(deleted_file, FileDispositionInfo, &disposition, sizeof(disposition))
      ? nullptr : FixtureFailure(env, "deleted file");
}

napi_value FixtureReleaseDeleted(napi_env, napi_callback_info) {
  if (deleted_file != INVALID_HANDLE_VALUE) CloseHandle(deleted_file);
  deleted_file = INVALID_HANDLE_VALUE;
  return nullptr;
}

HANDLE closed_process = nullptr;

// startClosed(commandLine): a process that nobody may open without a privilege.
napi_value FixtureStartClosed(napi_env env, napi_callback_info info) {
  napi_value args[1], result;
  std::string command;
  PSECURITY_DESCRIPTOR descriptor = nullptr;
  if (closed_process || !InventoryArgs(env, info, 1, args) || !InventoryString(env, args[0], &command) ||
      !ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P", SDDL_REVISION_1, &descriptor, nullptr)) {
    return FixtureFailure(env, "process descriptor");
  }
  SECURITY_ATTRIBUTES security{sizeof(security), descriptor, FALSE};
  STARTUPINFOW startup{};
  startup.cb = sizeof(startup);
  PROCESS_INFORMATION process{};
  std::wstring line = Wide(command);
  const bool started = CreateProcessW(nullptr, line.data(), &security, nullptr, FALSE,
      CREATE_NO_WINDOW, nullptr, nullptr, &startup, &process) != FALSE;
  LocalFree(descriptor);
  if (!started) return FixtureFailure(env, "process start");
  CloseHandle(process.hThread);
  closed_process = process.hProcess;
  napi_create_uint32(env, process.dwProcessId, &result);
  return result;
}

// endClosed(keep): ends that process. With `keep` its handle stays open.
napi_value FixtureEndClosed(napi_env env, napi_callback_info info) {
  napi_value args[1];
  bool keep = false;
  if (!InventoryArgs(env, info, 1, args) || napi_get_value_bool(env, args[0], &keep) != napi_ok || !closed_process) {
    return FixtureFailure(env, "process end");
  }
  TerminateProcess(closed_process, 0);
  const bool ended = WaitForSingleObject(closed_process, 10000) == WAIT_OBJECT_0;
  if (!keep) {
    CloseHandle(closed_process);
    closed_process = nullptr;
  }
  return ended ? nullptr : FixtureFailure(env, "process still runs");
}

// plainError(kind, pid or path): the error of an open without any privilege of its own.
napi_value FixturePlainError(napi_env env, napi_callback_info info) {
  napi_value args[2], result;
  std::string kind, target;
  if (!InventoryArgs(env, info, 2, args) || !InventoryString(env, args[0], &kind) || !InventoryString(env, args[1], &target)) {
    return FixtureFailure(env, "plain open");
  }
  HANDLE handle = kind == "process"
      ? OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, static_cast<DWORD>(std::stoul(target)))
      : CreateFileW(Wide(target).c_str(), FILE_READ_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
  const DWORD error = GetLastError();
  const bool opened = handle != nullptr && handle != INVALID_HANDLE_VALUE;
  if (opened) CloseHandle(handle);
  napi_create_uint32(env, opened ? 0 : error, &result);
  return result;
}

// restrict(path, sddl): access list of a file or of a link itself, and its owner if the text
// names one. The owner of a file can always change its list, but not its owner.
napi_value FixtureRestrict(napi_env env, napi_callback_info info) {
  napi_value args[2];
  std::string path, sddl;
  PSECURITY_DESCRIPTOR descriptor = nullptr;
  if (!InventoryArgs(env, info, 2, args) || !InventoryString(env, args[0], &path) || !InventoryString(env, args[1], &sddl) ||
      !ConvertStringSecurityDescriptorToSecurityDescriptorW(Wide(sddl).c_str(), SDDL_REVISION_1, &descriptor, nullptr)) {
    return FixtureFailure(env, "file descriptor");
  }
  const bool owner = sddl.rfind("O:", 0) == 0;
  HANDLE file = INVALID_HANDLE_VALUE;
  if (owner) {
    file = CreateFileW(Wide(path).c_str(), WRITE_DAC | WRITE_OWNER, 7, nullptr, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
  } else {
    // CreateFileW also asks for rights that a closed file does not give to its owner.
    std::wstring name = L"\\??\\" + Wide(path);
    const auto bytes = static_cast<USHORT>(name.size() * sizeof(wchar_t));
    NativeUnicodeString unicode{bytes, bytes, name.data()};
    NativeObjectAttributes attributes{sizeof(attributes), nullptr, &unicode, kObjCaseInsensitive, nullptr, nullptr};
    NativeIoStatusBlock status{};
    if (NtCreateFileApi()(&file, WRITE_DAC, &attributes, &status, nullptr, FILE_ATTRIBUTE_NORMAL, 7,
            kFileOpen, kFileOpenReparsePoint, nullptr, 0) < 0) file = INVALID_HANDLE_VALUE;
  }
  const bool changed = file != INVALID_HANDLE_VALUE && SetKernelObjectSecurity(file,
      DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION | (owner ? OWNER_SECURITY_INFORMATION : 0), descriptor) != FALSE;
  if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
  LocalFree(descriptor);
  return changed ? nullptr : FixtureFailure(env, "file security");
}

// daemonList(path, sddl, daemon): gives an object of this account that owner and list, and
// tells how it is accepted for a daemon with this SID. The object is open to all afterwards.
napi_value FixtureDaemonList(napi_env env, napi_callback_info info) {
  napi_value args[3], result;
  std::string path, sddl;
  InventoryRoles roles{};
  roles.system = "S-1-5-18";
  PSECURITY_DESCRIPTOR descriptor = nullptr, open = nullptr;
  if (!InventoryArgs(env, info, 3, args) || !InventoryString(env, args[0], &path) || !InventoryString(env, args[1], &sddl) ||
      !InventoryString(env, args[2], &roles.daemon) ||
      !ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;;FA;;;WD)", SDDL_REVISION_1, &open, nullptr) ||
      !ConvertStringSecurityDescriptorToSecurityDescriptorW(Wide(sddl).c_str(), SDDL_REVISION_1, &descriptor, nullptr)) {
    return FixtureFailure(env, "list");
  }
  SECURITY_DESCRIPTOR_CONTROL control = 0;
  DWORD revision = 0;
  GetSecurityDescriptorControl(descriptor, &control, &revision);
  HANDLE object = CreateFileW(Wide(path).c_str(), READ_CONTROL | WRITE_DAC | WRITE_OWNER, 7, nullptr, OPEN_EXISTING,
      FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
  FILE_STANDARD_INFO facts{};
  const bool set = object != INVALID_HANDLE_VALUE &&
      GetFileInformationByHandleEx(object, FileStandardInfo, &facts, sizeof(facts)) &&
      SetKernelObjectSecurity(object, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION |
          ((control & SE_DACL_PROTECTED) ? PROTECTED_DACL_SECURITY_INFORMATION : UNPROTECTED_DACL_SECURITY_INFORMATION), descriptor);
  const bool directory = facts.Directory != FALSE;
  const std::string accepted = !set ? "" :
      directory && VerifyWindowsDaemonPrivateAcl(object, roles) ? "private" :
      VerifyWindowsDaemonChildAcl(object, roles, directory) ? "child" : "refused";
  if (set) SetKernelObjectSecurity(object, DACL_SECURITY_INFORMATION, open);
  if (object != INVALID_HANDLE_VALUE) CloseHandle(object);
  LocalFree(descriptor);
  LocalFree(open);
  if (!set) return FixtureFailure(env, "object security");
  napi_create_string_utf8(env, accepted.c_str(), accepted.size(), &result);
  return result;
}

// give(path, sddl): any owner and list, as an administrator. SeRestorePrivilege allows the
// change, SeBackupPrivilege the attributes that CreateFileW also asks for in a closed folder.
napi_value FixtureGive(napi_env env, napi_callback_info info) {
  napi_value args[2];
  std::string path, sddl;
  PSECURITY_DESCRIPTOR descriptor = nullptr;
  if (!InventoryArgs(env, info, 2, args) || !InventoryString(env, args[0], &path) || !InventoryString(env, args[1], &sddl) ||
      !ConvertStringSecurityDescriptorToSecurityDescriptorW(Wide(sddl).c_str(), SDDL_REVISION_1, &descriptor, nullptr)) {
    return FixtureFailure(env, "list");
  }
  SECURITY_DESCRIPTOR_CONTROL control = 0;
  DWORD revision = 0;
  GetSecurityDescriptorControl(descriptor, &control, &revision);
  const auto change = [&]() -> DWORD {
    HANDLE object = CreateFileW(Wide(path).c_str(), WRITE_DAC | WRITE_OWNER, 7, nullptr, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (object == INVALID_HANDLE_VALUE) return GetLastError();
    const DWORD changed = SetKernelObjectSecurity(object, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION |
        ((control & SE_DACL_PROTECTED) ? PROTECTED_DACL_SECURITY_INFORMATION : UNPROTECTED_DACL_SECURITY_INFORMATION), descriptor)
        ? ERROR_SUCCESS : GetLastError();
    CloseHandle(object);
    return changed;
  };
  const DWORD error = WithThreadPrivilege(kBackupPrivilege, [&]() -> DWORD {
    return WithThreadPrivilege(L"SeRestorePrivilege", change);
  });
  LocalFree(descriptor);
  return error == ERROR_SUCCESS ? nullptr : FixtureFailure(env, ("object security " + std::to_string(error)).c_str());
}

// arm(path, sddl or "", "before" or "after", skip): see ArmedChange.
napi_value FixtureArm(napi_env env, napi_callback_info info) {
  napi_value args[4];
  std::string path, sddl, when;
  uint32_t skip = 0;
  PSECURITY_DESCRIPTOR descriptor = nullptr;
  if (armed.file != INVALID_HANDLE_VALUE || !InventoryArgs(env, info, 4, args) || !InventoryString(env, args[0], &path) ||
      !InventoryString(env, args[1], &sddl) || !InventoryString(env, args[2], &when) || !ServiceUint32(env, args[3], &skip, 0, 10) ||
      (!sddl.empty() && !ConvertStringSecurityDescriptorToSecurityDescriptorW(Wide(sddl).c_str(), SDDL_REVISION_1, &descriptor, nullptr))) {
    return FixtureFailure(env, "change");
  }
  HANDLE file = INVALID_HANDLE_VALUE;
  const DWORD error = WithThreadPrivilege(kBackupPrivilege, [&]() -> DWORD {
    return WithThreadPrivilege(L"SeRestorePrivilege", [&]() -> DWORD {
      file = CreateFileW(Wide(path).c_str(), WRITE_DAC | DELETE, 7, nullptr, OPEN_EXISTING,
          FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
      return file == INVALID_HANDLE_VALUE ? GetLastError() : ERROR_SUCCESS;
    });
  });
  armed.list.clear();
  if (descriptor) {
    SECURITY_DESCRIPTOR_CONTROL control = 0;
    DWORD revision = 0;
    GetSecurityDescriptorControl(descriptor, &control, &revision);
    armed.information = DACL_SECURITY_INFORMATION |
        ((control & SE_DACL_PROTECTED) ? PROTECTED_DACL_SECURITY_INFORMATION : UNPROTECTED_DACL_SECURITY_INFORMATION);
    const auto* bytes = static_cast<const BYTE*>(descriptor);
    armed.list.assign(bytes, bytes + GetSecurityDescriptorLength(descriptor));
    LocalFree(descriptor);
  }
  if (error != ERROR_SUCCESS) return FixtureFailure(env, ("change " + std::to_string(error)).c_str());
  armed.after = when == "after";
  armed.skip = skip;
  armed.file = file;
  return nullptr;
}

// armed(): whether that change has not happened yet.
napi_value FixtureArmed(napi_env env, napi_callback_info) {
  napi_value result;
  napi_get_boolean(env, armed.file != INVALID_HANDLE_VALUE, &result);
  return result;
}

// pathAcl(path, profile name, roles): the check of the launch for a folder.
napi_value FixturePathAcl(napi_env env, napi_callback_info info) {
  napi_value args[3], result;
  std::string path, name;
  ServiceAclProfile profile;
  InventoryRoles roles{};
  if (!InventoryArgs(env, info, 3, args) || !InventoryString(env, args[0], &path) || !InventoryString(env, args[1], &name) ||
      !ParseServiceAclProfile(name, &profile) || !InventoryRolesArg(env, args[2], &roles)) return FixtureFailure(env, "path");
  napi_get_boolean(env, VerifyWindowsPathServiceAcl(path, roles, profile), &result);
  return result;
}

// readLog(directory, base, account): the live log file as the observer reads it.
napi_value FixtureReadLog(napi_env env, napi_callback_info info) {
  napi_value args[3], result;
  std::string path, base, account;
  if (!InventoryArgs(env, info, 3, args) || !InventoryString(env, args[0], &path) ||
      !InventoryString(env, args[1], &base) || !InventoryString(env, args[2], &account)) {
    return FixtureFailure(env, "log");
  }
  HANDLE directory = OpenWindowsPathNoFollow(path, FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES, VerifiedObjectType::Directory);
  if (directory == INVALID_HANDLE_VALUE) return FixtureFailure(env, "log directory");
  std::vector<LogObserverEntry> entries;
  LogObserverFileRead read;
  LogObserverOutcome outcome = LogObserverScanFamily(directory, {base + "_rCURRENT.log"}, base, account, &entries);
  if (outcome.status == LogObserverStatus::Ok) {
    outcome = LogObserverReadFile(directory, entries[0].name, entries[0].identity, account, 0, entries[0].length, 0, &read);
  }
  CloseHandle(directory);
  static const char* const names[] = {"ok", "retry", "stale", "limit", "denied", "failed"};
  napi_create_object(env, &result);
  ServiceSetString(env, result, "status", names[static_cast<size_t>(outcome.status)]);
  ServiceSetString(env, result, "text", std::string(read.copied.begin(), read.copied.end()));
  return result;
}

// belong([pid, parent, start, ...], owners, rootOwner): the first process is the root.
napi_value FixtureBelong(napi_env env, napi_callback_info info) {
  napi_value args[3], result;
  std::string root_owner;
  uint32_t length = 0;
  if (!InventoryArgs(env, info, 3, args) || !InventoryString(env, args[2], &root_owner) ||
      napi_get_array_length(env, args[1], &length) != napi_ok) return FixtureFailure(env, "tree");
  std::vector<ServiceProcessFacts> processes(length);
  for (uint32_t index = 0; index < length; ++index) {
    uint32_t numbers[3]{};
    napi_value value;
    for (uint32_t field = 0; field < 3; ++field) {
      if (napi_get_element(env, args[0], index * 3 + field, &value) != napi_ok ||
          napi_get_value_uint32(env, value, &numbers[field]) != napi_ok) return FixtureFailure(env, "tree");
    }
    if (napi_get_element(env, args[1], index, &value) != napi_ok ||
        !InventoryString(env, value, &processes[index].owner)) return FixtureFailure(env, "tree");
    processes[index].pid = numbers[0];
    processes[index].parent_pid = numbers[1];
    processes[index].start_time = numbers[2];
  }
  napi_get_boolean(env, WindowsDescendantsBelong(processes, processes[0].pid, root_owner), &result);
  return result;
}

napi_value InitWindowsServiceFixture(napi_env env, napi_value exports) {
  // Captures the intrinsics of the production argument parsers. Its exports stay private.
  napi_value initialized;
  if (napi_create_object(env, &initialized) != napi_ok || Init(env, initialized) == nullptr) return nullptr;
  napi_property_descriptor methods[] = {
    {"reset", nullptr, ResetFakeService, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"configure", nullptr, ConfigureFakeService, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"read", nullptr, ReadFakeService, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"plan", nullptr, PlanFakeService, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"query", nullptr, QueryWin32Service, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"protect", nullptr, ProtectWin32Service, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"setStartType", nullptr, SetWin32ServiceStartType, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"setFailureActions", nullptr, SetWin32ServiceFailureActions, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"setFailureFlag", nullptr, SetWin32ServiceFailureActionsFlag, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"stop", nullptr, StopWin32Service, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"bootIdentity", nullptr, FixtureBootIdentity, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"readBootId", nullptr, ReadBootId, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"lineageBootId", nullptr, FixtureLineageBootId, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"processFacts", nullptr, ReadProcessFacts, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"processTree", nullptr, EnumerateProcessTree, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"privileges", nullptr, FixturePrivileges, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"failReverts", nullptr, FixtureFailReverts, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"planResource", nullptr, PlanWin32ServiceResource, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"pretendParent", nullptr, FixturePretendParent, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"holdDeleted", nullptr, FixtureHoldDeleted, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"releaseDeleted", nullptr, FixtureReleaseDeleted, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"startClosed", nullptr, FixtureStartClosed, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"endClosed", nullptr, FixtureEndClosed, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"plainError", nullptr, FixturePlainError, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"restrict", nullptr, FixtureRestrict, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"daemonList", nullptr, FixtureDaemonList, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"give", nullptr, FixtureGive, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"arm", nullptr, FixtureArm, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"armed", nullptr, FixtureArmed, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"pathAcl", nullptr, FixturePathAcl, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"openRoot", nullptr, OpenServiceExternalRoot, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"readObject", nullptr, ReadServiceExternalObject, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"closeRoot", nullptr, CloseServiceHandle, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"readLog", nullptr, FixtureReadLog, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"belong", nullptr, FixtureBelong, nullptr, nullptr, nullptr, napi_default, nullptr},
  };
  napi_define_properties(env, exports, sizeof(methods) / sizeof(methods[0]), methods);
  return exports;
}
NAPI_MODULE(NODE_GYP_MODULE_NAME, InitWindowsServiceFixture)
}  // namespace
