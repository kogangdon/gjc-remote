import { spawn } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { once } from "node:events";
import { lstat, mkdir, readFile, readdir, realpath, writeFile } from "node:fs/promises";
import { request } from "node:http";
import { dirname, isAbsolute, join, relative, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { HostRegistry } from "../bot/src/host-registry.js";
import { waitForHost, waitForRegisteredHeartbeatPong } from "./local-smoke-heartbeat.js";

// Operator-invoked QA only, never a daemon endpoint or a transport/proxy API.
// The caller admits the package BEFORE importing/running it with its bundled Bun.
const SCRIPT = fileURLToPath(import.meta.url);
const VERIFIER = resolve(dirname(SCRIPT), "..");
const HELPER = join(dirname(SCRIPT), "portable-daemon-console.exe");
const HELPER_RECEIPT = join(dirname(SCRIPT), "portable-daemon-console.sha256");
const HOST_STATE = "C:\\ProgramData\\gjc-remote\\host-state";
const POWERSHELL = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
const PROMPT = "Reply with exactly ZIP_LOOPBACK_OK";
const REPLY = "ZIP_LOOPBACK_OK";
const SUCCESS_LIMIT = 192 * 1024;
const OVERSIZE_LIMIT = 128 * 1024;
const STOP_TIMEOUT_MS = 20_000;
const LIMITATIONS = Object.freeze([
  "Operator-prepared offline Windows x64 guest and prior package admission are prerequisites, not attested here.",
  "A protected administrator-built console harness and digest receipt are required; no runtime compilation or elevation.",
  "The real daemon uses the provisioned machine-wide host-state directory; it is never cleared or redirected.",
  "Only one fixed local text request is exercised; no Discord, real provider credentials, tools, services, signing, publication, or native provenance claim.",
  "An HTTP 413 before the provider handler has no receiver body-byte measurement; receiver bytes remain null.",
]);

// Compile this exact UTF-8 source offline during guest preparation, not at run
// time. The protected JSON digest receipt has exactly sourceSha256 and
// executableSha256. Both generated files stay OUTSIDE the transport packages.
// This harness has no arbitrary command/entrypoint/argument interface.
export const PORTABLE_DAEMON_CONSOLE_SOURCE = String.raw`using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;
public static class PortableDaemonConsole {
  const uint PROC_THREAD_ATTRIBUTE_JOB_LIST = 0x0002000D;
  const uint PROC_THREAD_ATTRIBUTE_HANDLE_LIST = 0x00020002;
  const uint EXTENDED_STARTUPINFO_PRESENT = 0x00080000, CREATE_SUSPENDED = 0x00000004;
  delegate bool CtrlHandler(uint signal);
  static CtrlHandler keepAlive = signal => signal == 0;
  [DllImport("kernel32.dll")] static extern bool FreeConsole();
  [DllImport("kernel32.dll", SetLastError=true)] static extern bool AllocConsole();
  [DllImport("kernel32.dll")] static extern bool SetConsoleCtrlHandler(CtrlHandler handler, bool add);
  [DllImport("kernel32.dll")] static extern uint GetConsoleProcessList([Out] uint[] list, uint count);
  [DllImport("kernel32.dll")] static extern bool GenerateConsoleCtrlEvent(uint signal, uint group);
  [DllImport("kernel32.dll", CharSet=CharSet.Unicode)] static extern IntPtr CreateJobObject(IntPtr attributes, string name);
  [DllImport("kernel32.dll")] static extern bool SetInformationJobObject(IntPtr job, int kind, IntPtr info, uint size);
  [DllImport("kernel32.dll")] static extern bool TerminateJobObject(IntPtr job, uint exitCode);
  [DllImport("kernel32.dll", SetLastError=true)] static extern bool QueryInformationJobObject(IntPtr job, int kind, out BasicAccountingInformation info, uint size, out uint returned);
  [DllImport("kernel32.dll", SetLastError=true)] static extern bool InitializeProcThreadAttributeList(IntPtr list, int count, uint flags, ref UIntPtr size);
  [DllImport("kernel32.dll", SetLastError=true)] static extern bool UpdateProcThreadAttribute(IntPtr list, uint flags, UIntPtr attribute, IntPtr value, UIntPtr size, IntPtr previous, IntPtr returned);
  [DllImport("kernel32.dll")] static extern void DeleteProcThreadAttributeList(IntPtr list);
  [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true, ExactSpelling=true)] static extern bool CreateProcessW(string application, StringBuilder command, IntPtr processSecurity, IntPtr threadSecurity, bool inheritHandles, uint flags, IntPtr environment, string directory, ref StartupInfoEx startup, out ProcessInformation process);
  [DllImport("kernel32.dll")] static extern bool CreatePipe(out SafeFileHandle read, out SafeFileHandle write, ref SecurityAttributes attributes, uint size);
  [DllImport("kernel32.dll")] static extern bool SetHandleInformation(SafeFileHandle handle, uint mask, uint flags);
  [DllImport("kernel32.dll")] static extern bool IsProcessInJob(IntPtr process, IntPtr job, out bool member);
  [DllImport("kernel32.dll")] static extern uint ResumeThread(IntPtr thread);
  [DllImport("kernel32.dll")] static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);
  [DllImport("kernel32.dll")] static extern bool GetExitCodeProcess(IntPtr process, out uint exitCode);
  [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
  [StructLayout(LayoutKind.Sequential)] struct SecurityAttributes {
    public int size; public IntPtr descriptor; public int inherit;
  }
  [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)] struct StartupInfo {
    public int size; public string reserved, desktop, title;
    public uint x, y, xSize, ySize, xChars, yChars, fill, flags;
    public ushort showWindow, reservedSize; public IntPtr reservedBytes, input, output, error;
  }
  [StructLayout(LayoutKind.Sequential)] struct StartupInfoEx {
    public StartupInfo startup; public IntPtr attributes;
  }
  [StructLayout(LayoutKind.Sequential)] struct ProcessInformation {
    public IntPtr process, thread; public uint processId, threadId;
  }
  [StructLayout(LayoutKind.Sequential)] struct BasicAccountingInformation {
    public long totalUserTime, totalKernelTime, periodUserTime, periodKernelTime;
    public uint totalPageFaults, totalProcesses, activeProcesses, totalTerminatedProcesses;
  }
  [StructLayout(LayoutKind.Sequential)] struct BasicLimits {
    public long processTime, jobTime; public uint flags;
    public UIntPtr minWorkingSet, maxWorkingSet; public uint activeProcesses;
    public UIntPtr affinity; public uint priority, scheduling;
  }
  [StructLayout(LayoutKind.Sequential)] struct IoCounters {
    public ulong readOps, writeOps, otherOps, readBytes, writeBytes, otherBytes;
  }
  [StructLayout(LayoutKind.Sequential)] struct ExtendedLimits {
    public BasicLimits basic; public IoCounters io;
    public UIntPtr processMemory, jobMemory, peakProcessMemory, peakJobMemory;
  }
  sealed class LogFacts {
    public long characters;
    public bool problem, hostStateBlocked;
  }
  static async Task Drain(StreamReader reader, LogFacts facts) {
    char[] buffer = new char[4096]; string carry = ""; int count;
    while ((count = await reader.ReadAsync(buffer, 0, buffer.Length)) != 0) {
      string window = carry + new string(buffer, 0, count);
      facts.characters += count;
      foreach (string marker in new [] { "shutdown timed out", "shutdown failed",
        "SessionPool: shutdown session disposal timed out", "SessionPool: failed to dispose shutdown session",
        "SessionPool: session creation wait timed out", "Failed to dispose GJC SDK sessions",
        "SessionPool: containment hold release failed", "SessionPool: late-created session disposal timed out",
        "SessionPool: managed replacement session disposal timed out", "SessionPool: managed replacement session disposal failed",
        "failed to close websocket during shutdown", "failed to dispose",
        "failed to finish unpublished session disposal", "unhandled rejection",
        "uncaught exception", "no model profile configured", "not a usable profile name" }) {
        if (window.IndexOf(marker, StringComparison.OrdinalIgnoreCase) >= 0) facts.problem = true;
      }
      if (window.IndexOf("host state unavailable", StringComparison.OrdinalIgnoreCase) >= 0)
        facts.hostStateBlocked = true;
      if (facts.characters > 4 * 1024 * 1024) facts.problem = true;
      carry = window.Substring(Math.Max(0, window.Length - 128));
    }
  }
  static bool LocalPath(string value) {
    return value.Length > 3 && value[1] == ':' && value[2] == '\\' &&
      value.IndexOfAny(new [] { '"', '\r', '\n', '\0' }) < 0 &&
      String.Equals(value, Path.GetFullPath(value), StringComparison.OrdinalIgnoreCase);
  }
  static bool EmptyJob(IntPtr job, IntPtr process, int milliseconds) {
    Stopwatch deadline = Stopwatch.StartNew();
    while (true) {
      BasicAccountingInformation accounting; uint returned;
      uint size = (uint)Marshal.SizeOf(typeof(BasicAccountingInformation));
      if (!QueryInformationJobObject(job, 1, out accounting, size, out returned) || returned != size) return false;
      if (accounting.activeProcesses == 0 && WaitForSingleObject(process, 0) == 0) return true;
      if (deadline.ElapsedMilliseconds >= milliseconds) return false;
      Thread.Sleep(25);
    }
  }
  public static int Main(string[] args) {
    TextReader input = Console.In; TextWriter output = Console.Out;
    ProcessInformation child = new ProcessInformation(); IntPtr job = IntPtr.Zero;
    IntPtr attributes = IntPtr.Zero, jobList = IntPtr.Zero, handleList = IntPtr.Zero;
    SafeFileHandle inRead = null, inWrite = null, outRead = null, outWrite = null, errRead = null, errWrite = null;
    StreamReader outReader = null, errReader = null;
    LogFacts stdout = new LogFacts(), stderr = new LogFacts();
    Task outTask = null, errTask = null;
    bool forced = false, attributesInitialized = false, jobDrained = false;
    try {
      if (args.Length != 2 || !LocalPath(args[0]) || !LocalPath(args[1])) return 2;
      string runtime = Path.Combine(args[0], @"runtime\bun.exe");
      string entry = Path.Combine(args[0], @"daemon\src\daemon.js");
      string work = Path.Combine(args[1], "workspace");
      if (!File.Exists(runtime) || !File.Exists(entry) || !Directory.Exists(work)) return 3;
      FreeConsole();
      if (!AllocConsole() || !SetConsoleCtrlHandler(keepAlive, true)) return 4;
      job = CreateJobObject(IntPtr.Zero, null);
      ExtendedLimits limits = new ExtendedLimits(); limits.basic.flags = 0x2000;
      int size = Marshal.SizeOf(typeof(ExtendedLimits)); IntPtr info = Marshal.AllocHGlobal(size);
      try {
        Marshal.StructureToPtr(limits, info, false);
        if (job == IntPtr.Zero || !SetInformationJobObject(job, 9, info, (uint)size)) return 5;
      } finally { Marshal.FreeHGlobal(info); }
      SecurityAttributes security = new SecurityAttributes();
      security.size = Marshal.SizeOf(typeof(SecurityAttributes)); security.inherit = 1;
      if (!CreatePipe(out inRead, out inWrite, ref security, 0) ||
          !CreatePipe(out outRead, out outWrite, ref security, 0) ||
          !CreatePipe(out errRead, out errWrite, ref security, 0) ||
          !SetHandleInformation(outRead, 1, 0) || !SetHandleInformation(errRead, 1, 0)) return 6;
      inWrite.Dispose(); // The daemon receives EOF, never the helper's STOP channel.
      UIntPtr attributeSize = UIntPtr.Zero;
      if (InitializeProcThreadAttributeList(IntPtr.Zero, 2, 0, ref attributeSize) ||
          Marshal.GetLastWin32Error() != 122 || attributeSize == UIntPtr.Zero) return 6;
      attributes = Marshal.AllocHGlobal(checked((int)attributeSize.ToUInt64()));
      if (!InitializeProcThreadAttributeList(attributes, 2, 0, ref attributeSize)) return 6;
      attributesInitialized = true;
      jobList = Marshal.AllocHGlobal(IntPtr.Size); Marshal.WriteIntPtr(jobList, job);
      // The job handle is non-inheritable and deliberately absent from HANDLE_LIST.
      // Helper loss at ANY point after CreateProcess therefore closes the last
      // job handle and kills the already-contained root, even before it resumes.
      if (!UpdateProcThreadAttribute(attributes, 0, new UIntPtr(PROC_THREAD_ATTRIBUTE_JOB_LIST), jobList,
          new UIntPtr((uint)IntPtr.Size), IntPtr.Zero, IntPtr.Zero)) return 6;
      handleList = Marshal.AllocHGlobal(3 * IntPtr.Size);
      Marshal.WriteIntPtr(handleList, 0, inRead.DangerousGetHandle());
      Marshal.WriteIntPtr(handleList, IntPtr.Size, outWrite.DangerousGetHandle());
      Marshal.WriteIntPtr(handleList, 2 * IntPtr.Size, errWrite.DangerousGetHandle());
      if (!UpdateProcThreadAttribute(attributes, 0, new UIntPtr(PROC_THREAD_ATTRIBUTE_HANDLE_LIST), handleList,
          new UIntPtr((uint)(3 * IntPtr.Size)), IntPtr.Zero, IntPtr.Zero)) return 6;
      StartupInfoEx start = new StartupInfoEx(); start.attributes = attributes;
      start.startup.size = Marshal.SizeOf(typeof(StartupInfoEx)); start.startup.flags = 0x100;
      start.startup.input = inRead.DangerousGetHandle(); start.startup.output = outWrite.DangerousGetHandle();
      start.startup.error = errWrite.DangerousGetHandle();
      StringBuilder command = new StringBuilder("\"" + runtime + "\" --no-install --no-env-file \"" + entry + "\"");
      // No NEW_CONSOLE, NEW_PROCESS_GROUP, BREAKAWAY, or uncontained fallback.
      if (!CreateProcessW(runtime, command, IntPtr.Zero, IntPtr.Zero, true,
          EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED, IntPtr.Zero, work, ref start, out child)) return 6;
      inRead.Dispose(); outWrite.Dispose(); errWrite.Dispose();
      bool member; BasicAccountingInformation initial; uint returned;
      uint accountingSize = (uint)Marshal.SizeOf(typeof(BasicAccountingInformation));
      if (!IsProcessInJob(child.process, job, out member) || !member ||
          !QueryInformationJobObject(job, 1, out initial, accountingSize, out returned) || returned != accountingSize ||
          initial.activeProcesses != 1 || initial.totalProcesses != 1 || WaitForSingleObject(child.process, 0) != 258) return 6;
      outReader = new StreamReader(new FileStream(outRead, FileAccess.Read, 4096, false));
      errReader = new StreamReader(new FileStream(errRead, FileAccess.Read, 4096, false));
      outTask = Drain(outReader, stdout); errTask = Drain(errReader, stderr);
      if (ResumeThread(child.thread) != 1) return 6;
      CloseHandle(child.thread); child.thread = IntPtr.Zero;
      output.WriteLine("HELPER_PID=" + Process.GetCurrentProcess().Id);
      output.WriteLine("CHILD_PID=" + child.processId); output.WriteLine("READY=1"); output.Flush();
      Task<string> stop = Task.Factory.StartNew(() => input.ReadLine());
      Stopwatch deadline = Stopwatch.StartNew();
      while (!stop.Wait(50) && deadline.ElapsedMilliseconds < 75000 && WaitForSingleObject(child.process, 0) == 258) {}
      if (WaitForSingleObject(child.process, 0) != 258) return 7;
      if (!stop.IsCompleted || stop.Result != "STOP") return 8;
      uint[] ids = new uint[3]; uint members = GetConsoleProcessList(ids, (uint)ids.Length);
      if (members != 2 || Array.IndexOf(ids, child.processId) < 0 ||
        Array.IndexOf(ids, (uint)Process.GetCurrentProcess().Id) < 0) return 9;
      output.WriteLine("CONSOLE_MEMBERS=2");
      if (!GenerateConsoleCtrlEvent(0, 0)) return 10;
      output.WriteLine("CTRL_C=sent"); output.Flush();
      if (WaitForSingleObject(child.process, 15000) != 0) return 11;
      // Direct-child exit alone cannot prove that job close kills no descendants.
      if (!EmptyJob(job, child.process, 2000)) return 16;
      jobDrained = true; output.WriteLine("JOB_ACTIVE_PROCESSES=0");
      if (!Task.WaitAll(new [] { outTask, errTask }, 2000)) return 12;
      uint daemonExit;
      if (!GetExitCodeProcess(child.process, out daemonExit)) return 17;
      output.WriteLine("DAEMON_EXIT=" + daemonExit);
      return daemonExit == 0 && !stdout.problem && !stderr.problem ? 0 : 13;
    } catch { return 14; }
    finally {
      if (child.process != IntPtr.Zero && !jobDrained) {
        forced = true;
        bool terminated = TerminateJobObject(job, 1);
        if (!EmptyJob(job, child.process, 2000) || !terminated) stdout.problem = true;
      }
      if (job != IntPtr.Zero) CloseHandle(job);
      if (outTask != null && errTask != null) {
        try { if (!Task.WaitAll(new [] { outTask, errTask }, 1000)) stdout.problem = true; }
        catch { stdout.problem = true; }
      }
      if (outReader != null) outReader.Dispose(); if (errReader != null) errReader.Dispose();
      foreach (SafeFileHandle handle in new [] { inRead, inWrite, outRead, outWrite, errRead, errWrite })
        if (handle != null) handle.Dispose();
      if (child.thread != IntPtr.Zero) CloseHandle(child.thread);
      if (child.process != IntPtr.Zero) CloseHandle(child.process);
      if (attributesInitialized) DeleteProcThreadAttributeList(attributes);
      if (attributes != IntPtr.Zero) Marshal.FreeHGlobal(attributes);
      if (jobList != IntPtr.Zero) Marshal.FreeHGlobal(jobList);
      if (handleList != IntPtr.Zero) Marshal.FreeHGlobal(handleList);
      output.WriteLine("SHUTDOWN_PROBLEM=" + (stdout.problem || stderr.problem ? "1" : "0"));
      output.WriteLine("HOST_STATE_BLOCKED=" + (stdout.hostStateBlocked || stderr.hostStateBlocked ? "1" : "0"));
      output.WriteLine("FORCED_CLEANUP=" + (forced ? "1" : "0")); output.Flush();
    }
  }
}
`;

// Conservative ACL proof: standard non-admin token only; no non-administrator
// writer on helper/receipt/source, and no ability to replace them through an
// ancestor. We do not change ACLs, compile, launch an arbitrary script, or elevate.
const ACL_CHECK = String.raw`$ErrorActionPreference = 'Stop'
# Windows PowerShell emits module-loading progress on stderr under -EncodedCommand.
$ProgressPreference = 'SilentlyContinue'
try {
  $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
  $user = $identity.User.Value
  $privileged = @('S-1-5-18', 'S-1-5-32-544')
  $systemOwners = $privileged + @('S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
  if ($privileged -contains $user) { throw 'token' }
  foreach ($group in $identity.Groups) { if ($privileged -contains $group.Value) { throw 'token' } }
  $write = [Security.AccessControl.FileSystemRights]::Write -bor [Security.AccessControl.FileSystemRights]::Delete -bor [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor [Security.AccessControl.FileSystemRights]::ChangePermissions -bor [Security.AccessControl.FileSystemRights]::TakeOwnership
  $replace = [Security.AccessControl.FileSystemRights]::Delete -bor [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor [Security.AccessControl.FileSystemRights]::ChangePermissions -bor [Security.AccessControl.FileSystemRights]::TakeOwnership
  function Check([string]$path, [long]$mask, [bool]$writable, [bool]$ownable) {
    $item = Get-Item -LiteralPath $path -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'reparse' }
    $acl = Get-Acl -LiteralPath $path
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    $owners = if ($mask -eq $replace) { $systemOwners } else { $privileged }
    if ($owners -notcontains $owner -and !($ownable -and $owner -eq $user)) { throw 'owner' }
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
      if ($rule.AccessControlType -ne 'Allow' -or ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0) { continue }
      $sid = $rule.IdentityReference.Value
      if (([long]$rule.FileSystemRights -band $mask) -ne 0 -and $systemOwners -notcontains $sid -and !($writable -and $sid -eq $user)) { throw 'writer' }
      if ($writable -and $sid -eq $user -and !$ownable -and ([long]$rule.FileSystemRights -band 0xC0000) -ne 0) { throw 'permissions' }
    }
  }
  function Parents([string]$path, [bool]$scratch) {
    $parent = [IO.Directory]::GetParent($path)
    while ($null -ne $parent) {
      Check $parent.FullName $replace $scratch $scratch
      $parent = $parent.Parent
    }
  }
  foreach ($path in @($env:ZIP_SMOKE_HELPER, $env:ZIP_SMOKE_RECEIPT, $env:ZIP_SMOKE_SOURCE)) {
    Check $path $write $false $false
    Parents $path $false
  }
  Check $env:ZIP_SMOKE_STATE $write $true $true
  Parents $env:ZIP_SMOKE_STATE $true
  Check 'C:\ProgramData\gjc-remote\host-state' $write $true $false
  Parents 'C:\ProgramData\gjc-remote\host-state' $false
  foreach ($item in @(Get-ChildItem -LiteralPath 'C:\ProgramData\gjc-remote\host-state' -Force)) {
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'state-entry' }
    Check $item.FullName $write $true $true
  }
  [Console]::Out.WriteLine('PORTABLE_SMOKE_ACL_OK')
} catch { exit 1 }
`;

function failure(code) {
  const error = new Error(code);
  error.code = code;
  return error;
}

function contained(parent, child) {
  const suffix = relative(parent, child);
  return suffix === "" || (!suffix.startsWith("..") && !isAbsolute(suffix));
}

export function validatePortableDaemonSmokeOptions(options) {
  if (!options || Object.getPrototypeOf(options) !== Object.prototype ||
      Object.keys(options).some((key) => !["root", "state", "mode", "runId"].includes(key))) {
    throw failure("INVALID_DAEMON_SMOKE_OPTIONS");
  }
  const { root, state, mode, runId } = options;
  if (!["success", "oversize"].includes(mode) ||
      typeof runId !== "string" || !/^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/.test(runId)) {
    throw failure("INVALID_DAEMON_SMOKE_OPTIONS");
  }
  for (const value of [root, state]) {
    if (typeof value !== "string" || !isAbsolute(value) || /[\0\r\n"]/.test(value) ||
        value.startsWith("\\\\") || resolve(value) === dirname(resolve(value))) {
      throw failure("INVALID_DAEMON_SMOKE_PATH");
    }
  }
  const paths = { root: resolve(root), state: resolve(state), mode, runId };
  for (const other of [paths.root, VERIFIER, resolve(HOST_STATE)]) {
    if (contained(other, paths.state) || contained(paths.state, other)) {
      throw failure("DAEMON_SMOKE_STATE_OVERLAP");
    }
  }
  return paths;
}

async function canonicalDirectory(directory) {
  let cursor = directory;
  while (true) {
    const stat = await lstat(cursor);
    if (!stat.isDirectory() || stat.isSymbolicLink()) throw failure("UNSAFE_DAEMON_SMOKE_DIRECTORY");
    const parent = dirname(cursor);
    if (parent === cursor) break;
    cursor = parent;
  }
  const canonical = await realpath(directory);
  if (canonical.toLowerCase() !== directory.toLowerCase()) throw failure("NONCANONICAL_DAEMON_SMOKE_DIRECTORY");
}

async function regularFile(file) {
  const stat = await lstat(file);
  if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1) throw failure("UNSAFE_DAEMON_SMOKE_FILE");
}

export async function validatePortableDaemonSmokeProjectInputs(state) {
  // SDK project discovery walks ancestors even when agentDir is isolated.
  // Refuse inherited settings, hooks, skills or context instead of loading them.
  for (let directory = state; ; directory = dirname(directory)) {
    for (const name of [".gjc", ".gemini", ".claude", ".codex", ".agent", ".agents", ".cursor", ".clinerules", "AGENTS.md", "CLAUDE.md", "GEMINI.md", "bunfig.toml", ".bunfig.toml"]) {
      try { await lstat(join(directory, name)); }
      catch (error) { if (error.code === "ENOENT") continue; throw error; }
      throw failure("AMBIENT_PROJECT_INPUT_REFUSED");
    }
    if (dirname(directory) === directory) break;
  }
}

async function protectedHarness(state) {
  await Promise.all([regularFile(HELPER), regularFile(HELPER_RECEIPT)]);
  const digest = JSON.parse(await readFile(HELPER_RECEIPT, "utf8"));
  if (!digest || Object.keys(digest).sort().join(",") !== "executableSha256,sourceSha256" ||
      ![digest.sourceSha256, digest.executableSha256].every((value) => typeof value === "string" && /^[a-f0-9]{64}$/.test(value))) {
    throw failure("CONSOLE_HARNESS_NOT_PROTECTED");
  }
  const sourceHash = createHash("sha256").update(PORTABLE_DAEMON_CONSOLE_SOURCE, "utf8").digest("hex");
  const executableHash = createHash("sha256").update(await readFile(HELPER)).digest("hex");
  if (digest.sourceSha256 !== sourceHash || digest.executableSha256 !== executableHash) {
    throw failure("CONSOLE_HARNESS_DIGEST_MISMATCH");
  }
  await new Promise((resolveCheck, reject) => {
    const child = spawn(POWERSHELL, ["-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", Buffer.from(ACL_CHECK, "utf16le").toString("base64")], {
      windowsHide: true,
      stdio: ["ignore", "pipe", "pipe"],
      env: {
        SystemRoot: "C:\\Windows", WINDIR: "C:\\Windows", PATH: "C:\\Windows\\System32",
        TEMP: state, TMP: state,
        ZIP_SMOKE_HELPER: HELPER, ZIP_SMOKE_RECEIPT: HELPER_RECEIPT,
        ZIP_SMOKE_SOURCE: SCRIPT, ZIP_SMOKE_STATE: state,
      },
    });
    let output = "";
    let invalidOutput = false;
    const timer = setTimeout(() => { invalidOutput = true; child.kill(); }, 15_000);
    child.stdout.on("data", (chunk) => {
      output += chunk.toString();
      if (output.length > 128) { invalidOutput = true; output = ""; child.kill(); }
    });
    child.stderr.on("data", () => { invalidOutput = true; });
    child.once("error", () => { clearTimeout(timer); reject(failure("CONSOLE_HARNESS_NOT_PROTECTED")); });
    child.once("close", (code) => {
      clearTimeout(timer);
      if (code === 0 && !invalidOutput && output.trim() === "PORTABLE_SMOKE_ACL_OK") resolveCheck();
      else reject(failure("CONSOLE_HARNESS_NOT_PROTECTED"));
    });
  });
}

export function portableDaemonEnvironment(state, token, registryPort) {
  const home = join(state, "home");
  // No ambient environment is inherited: no proxy, API key, preload, NODE_PATH,
  // SDK test injection, service bootstrap, user profile, or executable override.
  return {
    SystemRoot: "C:\\Windows", WINDIR: "C:\\Windows", PATH: "C:\\Windows\\System32",
    BUN_RUNTIME_TRANSPILER_CACHE_PATH: "0",
    HOME: home, USERPROFILE: home,
    APPDATA: join(home, "AppData", "Roaming"), LOCALAPPDATA: join(home, "AppData", "Local"),
    TEMP: join(state, "tmp"), TMP: join(state, "tmp"),
    GJC_CODING_AGENT_DIR: join(state, "profile"),
    GJC_MODEL_PRESET_REGISTRY_DISABLED: "1",
    HOST_ID: "zip-offline-check", HOST_TOKEN: token, HOST_LABEL: "portable loopback fixture",
    BOT_WS_URL: `ws://127.0.0.1:${registryPort}/`,
    GJC_SHUTDOWN_TIMEOUT_MS: "10000",
  };
}

function packet(type, fields = {}) {
  return `event: ${type}\ndata: ${JSON.stringify({ type, ...fields })}\n\n`;
}

function fixedResponse() {
  return packet("message_start", { message: {
    id: "msg_zip_check", type: "message", role: "assistant", model: "offline", content: [],
    stop_reason: null, stop_sequence: null, usage: { input_tokens: 8, output_tokens: 0 },
  } }) + packet("content_block_start", { index: 0, content_block: { type: "text", text: "" } }) +
    packet("content_block_delta", { index: 0, delta: { type: "text_delta", text: REPLY } }) +
    packet("content_block_stop", { index: 0 }) +
    packet("message_delta", { delta: { stop_reason: "end_turn", stop_sequence: null }, usage: { output_tokens: 4 } }) +
    packet("message_stop");
}

function fixedRequest(bytes) {
  const body = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  if (body.model !== "offline" || body.stream !== true || !Array.isArray(body.messages) || body.messages.length < 1 || body.messages.length > 8) return false;
  // The SDK adds volatile workspace/date context as additional user text.
  // No conversation replay, image, tool result, or assistant input is admitted.
  let prompts = 0;
  for (const message of body.messages) {
    if (message.role !== "user") return false;
    const blocks = typeof message.content === "string" ? [{ type: "text", text: message.content }] : message.content;
    if (!Array.isArray(blocks) || blocks.length < 1 || blocks.length > 8) return false;
    for (const block of blocks) {
      if (block.type !== "text" || typeof block.text !== "string") return false;
      if (block.text === PROMPT) prompts += 1;
    }
  }
  return prompts === 1;
}

// Fixed one-request byte meter, NOT a proxy: the destination, method, path,
// response, and prompt cannot be supplied by a caller. node:http ignores ambient
// proxy settings. No request body, headers, hashes or daemon logs are persisted.
export async function createPortableDaemonProvider(mode) {
  if (!["success", "oversize"].includes(mode)) throw failure("INVALID_DAEMON_SMOKE_OPTIONS");
  if (!globalThis.Bun?.serve) throw failure("BUNDLED_BUN_REQUIRED");
  const requestIdentity = randomUUID();
  const facts = {
    meterRequests: 0, outboundRequests: 0, providerHandlerCalls: 0,
    senderDeclaredBytes: null, sdkRequestBytes: null, sentBytes: null, receiverBytes: null,
    requestMatched: false, httpStatus: null, unexpectedRequest: false,
    bodyLimitBytes: mode === "success" ? SUCCESS_LIMIT : OVERSIZE_LIMIT,
  };
  let target;
  let meter;
  const close = async () => {
    // Start both stops even if one throws synchronously, and observe both
    // asynchronous outcomes before resolving the fixture's cleanup completion.
    const results = await Promise.allSettled([meter, target].map((server) => Promise.resolve().then(() => server?.stop(true))));
    if (results.some((result) => result.status === "rejected")) throw failure("PROVIDER_CLEANUP_FAILED");
  };
  try {
    target = Bun.serve({
      hostname: "127.0.0.1", port: 0, maxRequestBodySize: facts.bodyLimitBytes,
      async fetch(req) {
        facts.providerHandlerCalls += 1;
        try {
          const url = new URL(req.url);
          if (facts.providerHandlerCalls !== 1 || req.method !== "POST" || url.pathname !== "/v1/messages" || url.search ||
              req.headers.get("x-zip-smoke-request") !== requestIdentity || req.headers.has("authorization") || req.headers.has("x-api-key")) throw failure("UNEXPECTED_PROVIDER_REQUEST");
          const bytes = new Uint8Array(await req.arrayBuffer());
          facts.receiverBytes = bytes.byteLength;
          if (facts.receiverBytes !== facts.sentBytes || !fixedRequest(bytes)) throw failure("UNEXPECTED_PROVIDER_REQUEST");
          facts.requestMatched = true;
          return new Response(fixedResponse(), { headers: { "content-type": "text/event-stream", "cache-control": "no-store" } });
        } catch {
          facts.unexpectedRequest = true;
          return new Response("fixture refused", { status: 400 });
        }
      },
    });
    meter = Bun.serve({
      hostname: "127.0.0.1", port: 0, maxRequestBodySize: SUCCESS_LIMIT,
      async fetch(req) {
        facts.meterRequests += 1;
        try {
          const url = new URL(req.url);
          // SDK 0.20.0 config/model-auth.ts uses the noncredential literal N/A
          // for auth:none; the Anthropic adapter may serialize that sentinel.
          const authorization = req.headers.get("authorization");
          const apiKey = req.headers.get("x-api-key");
          if (facts.meterRequests !== 1 || req.method !== "POST" || url.pathname !== "/v1/messages" || url.search ||
              (authorization !== null && authorization !== "Bearer N/A") || (apiKey !== null && apiKey !== "N/A") ||
              ["cookie", "proxy-authorization", "cf-aig-authorization"].some((name) => req.headers.has(name))) throw failure("UNEXPECTED_PROVIDER_REQUEST");
          const bytes = new Uint8Array(await req.arrayBuffer());
          facts.sdkRequestBytes = bytes.byteLength;
          const declared = req.headers.get("content-length");
          facts.senderDeclaredBytes = declared === null ? null : Number(declared);
          if ((declared !== null && (!/^\d+$/.test(declared) || Number(declared) !== bytes.byteLength)) ||
              bytes.byteLength <= OVERSIZE_LIMIT || bytes.byteLength > SUCCESS_LIMIT || !fixedRequest(bytes)) {
            throw failure("UNEXPECTED_PROVIDER_REQUEST");
          }
          facts.sentBytes = bytes.byteLength;
          facts.outboundRequests += 1;
          const response = await new Promise((resolveResponse, reject) => {
            const outgoing = request({
              hostname: "127.0.0.1", port: target.port, path: "/v1/messages", method: "POST", agent: false,
              headers: { "content-type": "application/json", "content-length": bytes.byteLength, "x-zip-smoke-request": requestIdentity },
            }, (incoming) => {
              facts.httpStatus = incoming.statusCode;
              // This status belongs to the single request carrying exactly the
              // measured bytes. A built-in 413 intentionally never enters fetch.
              if (mode === "oversize" && incoming.statusCode === 413) facts.requestMatched = true;
              const chunks = [];
              let length = 0;
              incoming.on("data", (chunk) => {
                length += chunk.length;
                if (length > 16 * 1024) outgoing.destroy(failure("PROVIDER_RESPONSE_TOO_LARGE"));
                else chunks.push(chunk);
              });
              incoming.once("error", reject);
              incoming.once("end", () => resolveResponse(new Response(Buffer.concat(chunks), {
                status: incoming.statusCode,
                headers: { "content-type": incoming.statusCode === 200 ? "text/event-stream" : "text/plain", "cache-control": "no-store" },
              })));
            });
            outgoing.setTimeout(10_000, () => outgoing.destroy(failure("PROVIDER_HTTP_TIMEOUT")));
            outgoing.once("error", reject);
            outgoing.end(bytes);
          });
          return response;
        } catch {
          facts.unexpectedRequest = true;
          return new Response("fixture refused", { status: 400 });
        }
      },
    });
    if (target.hostname !== "127.0.0.1" || meter.hostname !== "127.0.0.1") throw failure("PROVIDER_NOT_LOOPBACK");
    return { facts, port: meter.port, close };
  } catch (error) {
    try { await deadline(close(), 5_000, "PROVIDER_CLEANUP_TIMEOUT"); }
    catch { throw failure("PROVIDER_CLEANUP_FAILED"); }
    throw error;
  }
}

async function prepareProfile(state, port) {
  for (const directory of ["home", "tmp", "profile", "workspace"]) await mkdir(join(state, directory));
  await mkdir(join(state, "home", "AppData", "Roaming"), { recursive: true });
  await mkdir(join(state, "home", "AppData", "Local"), { recursive: true });
  await writeFile(join(state, "profile", "SYSTEM.md"), "X".repeat(107 * 1024), { flag: "wx" });
  await writeFile(join(state, "profile", "config.yml"), `configSchemaVersion: 2
startup:
  networkPrewarm: false
disabledProviders: [ollama, llama.cpp, lm-studio, omlx, opencodex, vllm, sglang]
enabledModels: [zipfixture/offline]
modelProviderOrder: [zipfixture]
modelProfile:
  default: zip-loopback
modelRoles:
  default: zipfixture/offline
extensions: []
retry:
  enabled: false
  requestMaxRetries: 0
  streamMaxRetries: 0
`, { flag: "wx" });
  await writeFile(join(state, "profile", "models.yml"), `providers:
  zipfixture:
    baseUrl: http://127.0.0.1:${port}
    api: anthropic-messages
    auth: none
    models:
      - id: offline
        name: Offline fixture
        contextWindow: 16384
        maxTokens: 512
        input: [text]
        output: [text]
        cost: {input: 0, output: 0, cacheRead: 0, cacheWrite: 0}
profiles:
  zip-loopback:
    required_providers: []
    model_mapping:
      default: zipfixture/offline
      planner: zipfixture/offline
`, { flag: "wx" });
}

function deadline(promise, milliseconds, code) {
  let timer;
  return Promise.race([promise, new Promise((_, reject) => {
    timer = setTimeout(() => reject(failure(code)), milliseconds);
  })]).finally(() => clearTimeout(timer));
}

export function parsePortableDaemonConsoleEvidence(output) {
  const facts = { invalidConsoleEvidence: false, forcedCleanup: null, jobActiveProcesses: null };
  const seen = new Set();
  const fields = {
    HELPER_PID: "helperPid", CHILD_PID: "daemonPid", READY: "ready", CONSOLE_MEMBERS: "consoleMembers",
    CTRL_C: "ctrlC", DAEMON_EXIT: "daemonExit", SHUTDOWN_PROBLEM: "shutdownProblem",
    HOST_STATE_BLOCKED: "hostStateBlocked", FORCED_CLEANUP: "forcedCleanup", JOB_ACTIVE_PROCESSES: "jobActiveProcesses",
  };
  if (typeof output !== "string" || output.length > 2048 || !output.endsWith("\n")) {
    facts.invalidConsoleEvidence = true;
    return facts;
  }
  for (const line of output.slice(0, -1).split("\n")) {
    const [name, value, extra] = line.replace(/\r$/, "").split("=");
    if (!Object.hasOwn(fields, name) || seen.has(name) || extra !== undefined ||
        (name === "CTRL_C" ? value !== "sent" : !/^\d{1,10}$/.test(value))) {
      facts.invalidConsoleEvidence = true;
      continue;
    }
    seen.add(name);
    facts[fields[name]] = name === "CTRL_C" ? value : Number(value);
  }
  if (seen.size !== Object.keys(fields).length) facts.invalidConsoleEvidence = true;
  return facts;
}

function launchConsole(root, state, env, facts) {
  const child = spawn(HELPER, [root, state], { cwd: join(state, "workspace"), env, windowsHide: false, stdio: ["pipe", "pipe", "pipe"] });
  let output = "";
  child.stdout.on("data", (chunk) => {
    if (output.length + chunk.length > 2048) { facts.invalidConsoleEvidence = true; return; }
    output += chunk.toString();
  });
  child.stderr.on("data", () => { facts.invalidConsoleEvidence = true; });
  child.stdin.on("error", () => { facts.invalidConsoleEvidence = true; });
  const exited = new Promise((resolveExit) => {
    child.once("error", () => { facts.invalidConsoleEvidence = true; resolveExit(); });
    child.once("close", (code, signal) => {
      const evidence = parsePortableDaemonConsoleEvidence(output);
      evidence.invalidConsoleEvidence ||= facts.invalidConsoleEvidence;
      Object.assign(facts, evidence);
      facts.helperExit = code;
      facts.helperSignal = signal;
      if (facts.helperPid !== child.pid) facts.invalidConsoleEvidence = true;
      resolveExit();
    });
  });
  return { child, exited };
}

export function validatePortableDaemonSmokeEvidence(mode, facts) {
  const http = facts.http;
  const consoleFacts = facts.console;
  if (!["success", "oversize"].includes(mode) || !http || !consoleFacts ||
      facts.registryError || facts.registryAddress !== "127.0.0.1" || facts.peerCount !== 1 || facts.registered !== true || facts.heartbeat !== true || facts.invokeCount !== 1 || facts.toolEvents !== 0 ||
      http.meterRequests !== 1 || http.outboundRequests !== 1 || http.unexpectedRequest !== false || http.requestMatched !== true ||
      !Number.isSafeInteger(http.sdkRequestBytes) || http.sdkRequestBytes <= OVERSIZE_LIMIT || http.sdkRequestBytes > SUCCESS_LIMIT ||
      http.sentBytes !== http.sdkRequestBytes || (http.senderDeclaredBytes !== null && http.senderDeclaredBytes !== http.sdkRequestBytes) ||
      consoleFacts.invalidConsoleEvidence !== false || consoleFacts.ready !== 1 || consoleFacts.consoleMembers !== 2 || consoleFacts.ctrlC !== "sent" ||
      !Number.isSafeInteger(consoleFacts.daemonPid) || consoleFacts.daemonPid <= 0 || !Number.isSafeInteger(consoleFacts.helperPid) || consoleFacts.helperPid <= 0 ||
      consoleFacts.helperPid === consoleFacts.daemonPid || consoleFacts.daemonExit !== 0 || consoleFacts.helperExit !== 0 || consoleFacts.helperSignal !== null ||
      consoleFacts.shutdownProblem !== 0 || consoleFacts.hostStateBlocked !== 0 || consoleFacts.forcedCleanup !== 0 || consoleFacts.jobActiveProcesses !== 0 ||
      facts.wsClose?.code !== 1000 || facts.wsClose?.reason !== "daemon shutting down") {
    throw failure("DAEMON_SMOKE_EVIDENCE_INCOMPLETE");
  }
  if (mode === "success" ?
      (http.bodyLimitBytes !== SUCCESS_LIMIT || http.httpStatus !== 200 || http.providerHandlerCalls !== 1 || http.receiverBytes !== http.sdkRequestBytes ||
       facts.terminal !== "completed" || facts.invokeOk !== true || facts.exactReply !== true) :
      (http.bodyLimitBytes !== OVERSIZE_LIMIT || http.httpStatus !== 413 || http.providerHandlerCalls !== 0 || http.receiverBytes !== null ||
       facts.terminal !== "failed" || facts.invokeOk !== false || facts.exactReply !== false)) {
    throw failure("DAEMON_SMOKE_RESULT_MISMATCH");
  }
}

export async function runPortableDaemonSmoke(options) {
  const { root, state, mode, runId } = validatePortableDaemonSmokeOptions(options);
  const facts = {
    registryAddress: null, peerCount: 0, registered: false, heartbeat: false, invokeCount: 0,
    toolEvents: 0, invokeOk: null, terminal: null, exactReply: false, wsClose: null,
    http: null, console: { invalidConsoleEvidence: false, forcedCleanup: null, jobActiveProcesses: null },
  };
  const receipt = { schemaVersion: 1, evidenceClass: "portable-checkout-local-loopback-fixture", runId, mode,
    status: "BLOCKED", passed: false, facts, errorCode: null, limitations: [...LIMITATIONS] };
  let registry;
  let provider;
  let consoleRun;
  let stage = "preflight";
  try {
    if (Object.keys(process.env).some((key) => key.toUpperCase() === "GJC_REMOTE_SERVICE_COMPONENT")) throw failure("DAEMON_SMOKE_SERVICE_ENVIRONMENT_REFUSED");
    if (process.env.GJC_PORTABLE_CHECKOUT_TEST !== "1") throw failure("DAEMON_SMOKE_OPT_IN_REQUIRED");
    if (process.platform !== "win32" || process.arch !== "x64" || !process.versions.bun) throw failure("WINDOWS_X64_BUNDLED_BUN_REQUIRED");
    if (!/^[A-Za-z]:\\/.test(root) || !/^[A-Za-z]:\\/.test(state)) throw failure("LOCAL_WINDOWS_DRIVE_REQUIRED");
    await Promise.all([canonicalDirectory(root), canonicalDirectory(state), canonicalDirectory(HOST_STATE)]);
    const runtime = join(root, "runtime", "bun.exe");
    await Promise.all([regularFile(runtime), regularFile(join(root, "daemon", "src", "daemon.js"))]);
    if ((await realpath(process.execPath)).toLowerCase() !== (await realpath(runtime)).toLowerCase()) throw failure("BUNDLED_BUN_IDENTITY_MISMATCH");
    if ((await readdir(state)).length !== 0) throw failure("FRESH_EMPTY_SCRATCH_STATE_REQUIRED");
    await validatePortableDaemonSmokeProjectInputs(state);
    await protectedHarness(state);
    // Retained marker makes the scratch directory single-use, including failures.
    await writeFile(join(state, ".portable-daemon-smoke-lease"), `${runId}\n`, { flag: "wx" });
    stage = "exercise";
    provider = await createPortableDaemonProvider(mode);
    facts.http = provider.facts;
    const token = randomUUID();
    registry = new HostRegistry({ port: 0, tokensByHostId: new Map([["zip-offline-check", token]]), loopbackOnly: true,
      heartbeatIntervalMs: 400, heartbeatTimeoutMs: 15_000,
      invokeIdleTimeoutMs: 30_000, invokeHardCapMs: 40_000,
      onError: () => { facts.registryError = true; } });
    registry.wss.on("connection", (socket, req) => {
      facts.peerCount += 1;
      if (facts.peerCount !== 1 || req.socket.remoteAddress !== "127.0.0.1") { facts.registryError = true; socket.terminate(); }
      socket.on("error", () => { facts.registryError = true; });
      socket.on("close", (code, reason) => {
        facts.wsClose = { code, reason: String(reason) === "daemon shutting down" ? "daemon shutting down" : "[unexpected]" };
      });
    });
    if (!registry.wss.address()) await once(registry.wss, "listening");
    facts.registryAddress = registry.wss.address().address;
    if (facts.registryAddress !== "127.0.0.1") throw failure("REGISTRY_NOT_LOOPBACK");
    await prepareProfile(state, provider.port);
    consoleRun = launchConsole(root, state, portableDaemonEnvironment(state, token, registry.wss.address().port), facts.console);
    const earlyExit = consoleRun.exited.then(() => { throw failure("DAEMON_CONSOLE_EARLY_EXIT"); });
    const exercise = async () => {
      await waitForHost(registry, "zip-offline-check", 25_000);
      const socket = await waitForRegisteredHeartbeatPong(registry, "zip-offline-check", 15_000);
      facts.registered = registry.connections.get("zip-offline-check") === socket;
      facts.heartbeat = facts.registered;
      facts.invokeCount += 1;
      const result = await registry.invoke("zip-offline-check", join(state, "workspace"), { kind: "prompt", message: PROMPT },
        (event) => {
          if (/tool|gate|execution/i.test(String(event?.type ?? "")) ||
              event?.message?.content?.some?.((part) => part?.type === "toolCall" || part?.type === "tool_use")) facts.toolEvents += 1;
        }, 30_000, () => { facts.toolEvents += 1; throw failure("FIXTURE_GATE_REFUSED"); });
      facts.invokeOk = result.ok;
      facts.terminal = result.terminalDisposition ?? result.error?.terminalDisposition ?? null;
      facts.exactReply = result.text === REPLY;
    };
    let exerciseError;
    try { await deadline(Promise.race([exercise(), earlyExit]), 60_000, "DAEMON_SMOKE_TIMEOUT"); }
    catch (error) { exerciseError = error; }
    stage = "shutdown";
    if (consoleRun.child.exitCode === null && !consoleRun.child.killed) consoleRun.child.stdin.end("STOP\n");
    await deadline(consoleRun.exited, STOP_TIMEOUT_MS, "DAEMON_STOP_TIMEOUT");
    if (exerciseError) throw exerciseError;
    if (facts.registryError) throw failure("REGISTRY_ERROR");
    validatePortableDaemonSmokeEvidence(mode, facts);
  } catch (error) {
    receipt.errorCode = /^[A-Z][A-Z0-9_]{1,80}$/.test(error?.code ?? "") ? error.code : "DAEMON_SMOKE_REFUSED";
    receipt.status = stage === "preflight" || facts.console.hostStateBlocked === 1 ? "BLOCKED" : "FAIL";
  } finally {
    if (consoleRun && consoleRun.child.exitCode === null && consoleRun.child.signalCode === null && !consoleRun.child.killed) {
      facts.console.forcedCleanup = 1;
      consoleRun.child.kill(); // The non-inherited job contains the daemon from creation.
      await deadline(consoleRun.exited, 5_000, "CONSOLE_CLEANUP_TIMEOUT").catch(() => {});
      facts.console.forcedCleanup = 1;
      receipt.status = "FAIL";
      receipt.passed = false;
      receipt.errorCode ??= "FORCED_CONSOLE_CLEANUP";
    }
    try {
      if (registry) await deadline(registry.close(), 5_000, "REGISTRY_CLEANUP_TIMEOUT");
    } catch {
      // Only this fixture's sockets are eligible for cleanup. It cannot turn
      // timeout/forced shutdown into passing evidence.
      for (const socket of registry?.wss.clients ?? []) socket.terminate();
      receipt.status = "FAIL"; receipt.passed = false;
      receipt.errorCode ??= "REGISTRY_CLEANUP_FAILED";
    }
    try { if (provider) await deadline(provider.close(), 5_000, "PROVIDER_CLEANUP_TIMEOUT"); }
    catch {
      receipt.status = "FAIL"; receipt.passed = false;
      receipt.errorCode ??= "PROVIDER_CLEANUP_FAILED";
    }
  }
  if (receipt.errorCode === null) {
    receipt.status = "PASS";
    receipt.passed = true;
  }
  return receipt;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  // HostRegistry's existing production logger is deliberately unchanged. This
  // standalone fixture emits one path/secret-free receipt, not raw runtime logs;
  // any warning/error or unexpected log fails the run rather than hiding it.
  const saved = { log: console.log, warn: console.warn, error: console.error };
  let unexpectedLog = false;
  console.log = (message) => {
    if (typeof message !== "string" || !/^HostRegistry: (WS server listening on :0|host 'zip-offline-check' (connected \(|disconnected))/.test(message)) unexpectedLog = true;
  };
  console.warn = console.error = () => { unexpectedLog = true; };
  let receipt;
  try {
    if (process.argv.length !== 6) throw failure("INVALID_DAEMON_SMOKE_OPTIONS");
    const [root, state, mode, runId] = process.argv.slice(2);
    receipt = await runPortableDaemonSmoke({ root, state, mode, runId });
  } catch {
    receipt = { schemaVersion: 1, evidenceClass: "portable-checkout-local-loopback-fixture", runId: null, mode: null,
      status: "BLOCKED", passed: false, errorCode: "INVALID_DAEMON_SMOKE_OPTIONS", facts: {}, limitations: [...LIMITATIONS] };
  } finally {
    Object.assign(console, saved);
  }
  if (unexpectedLog) {
    receipt.status = "FAIL"; receipt.passed = false; receipt.errorCode = "UNEXPECTED_VERIFIER_LOG";
  }
  process.stdout.write(`${JSON.stringify(receipt)}\n`);
  process.exitCode = receipt.passed ? 0 : 1;
}
