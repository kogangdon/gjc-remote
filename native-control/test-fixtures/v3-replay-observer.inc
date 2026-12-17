// Included by test copy inside Init. The controller's export set is unchanged.
{
  if (!ReplayReady()) {
    napi_throw_error(env, nullptr, "unsafe test filesystem");
    return nullptr;
  }
  napi_value global, observer;
  napi_get_global(env, &global);
  napi_create_object(env, &observer);
  auto method = [&](const char* name, napi_callback callback) {
    napi_value function;
    napi_create_function(env, name, NAPI_AUTO_LENGTH, callback, nullptr, &function);
    napi_set_named_property(env, observer, name, function);
  };
  method("owner", [](napi_env e, napi_callback_info info) -> napi_value {
    napi_value args[1], result;
    int32_t fd;
    if (!InventoryArgs(e, info, 1, args) || napi_get_value_int32(e, args[0], &fd) != napi_ok || fd < 0) {
      napi_throw_error(e, nullptr, "expected held descriptor");
      return nullptr;
    }
    napi_create_int32(e, ReplayOwner(fd), &result);
    return result;
  });
  method("prepareHost", [](napi_env e, napi_callback_info) -> napi_value {
    napi_value result;
    napi_get_boolean(e, replay::prepareHost(), &result);
    return result;
  });
  method("management", [](napi_env e, napi_callback_info) -> napi_value {
    napi_value result;
    napi_get_boolean(e, ReplaySelectManagement(), &result);
    return result;
  });
  // Track the harness's external reserve-directory rename without giving
  // management a mutation primitive or inferring ownership from the name.
  method("observeReservation", [](napi_env e, napi_callback_info info) -> napi_value {
    napi_value args[2], result;
    std::string old_name, new_name;
    bool matched = false;
    if (replay::contained() && replay::trial.management && InventoryArgs(e, info, 2, args) &&
        InventoryString(e, args[0], &old_name) && InventoryString(e, args[1], &new_name) &&
        replay::component(new_name.c_str()) && old_name.size() == new_name.size() &&
        old_name.find("-reserve-") != std::string::npos && new_name.find("-reserve-") != std::string::npos) {
      for (auto& [inode, obj] : replay::trial.objects) {
        if (!obj.created || obj.name != old_name || !obj.parent ||
            obj.parent->path() != "/var/lib/gjc-remote/service-control/floor/history") continue;
        struct stat st{};
        if (replay::measured(obj.parent->held, new_name.c_str(), &st) && S_ISDIR(st.st_mode) &&
            st.st_ino == inode && replay::physicalPath(obj.held,
                replay::trial.physical + obj.parent->path() + "/" + new_name)) {
          obj.name = new_name;
          matched = true;
        }
        break;
      }
    }
    napi_get_boolean(e, matched, &result);
    return result;
  });
  method("metrics", [](napi_env e, napi_callback_info) -> napi_value {
    napi_value result;
    napi_create_object(e, &result);
    const auto& m = replayMetrics;
    ServiceSetDouble(e, result, "control", ReplayImmediate());
    ServiceSetDouble(e, result, "observerPins", replay::trial.objects.size());
    ServiceSetDouble(e, result, "rename", m.renamed);
    ServiceSetDouble(e, result, "lostClose", m.lostClose);
    ServiceSetDouble(e, result, "sourceFlush", m.sourceFlush);
    ServiceSetDouble(e, result, "destinationFlush", m.destinationFlush);
    ServiceSetDouble(e, result, "initial", m.initial);
    ServiceSetDouble(e, result, "interior", m.interior);
    ServiceSetDouble(e, result, "interiorNs", m.interior_ns);
    ServiceSetDouble(e, result, "otherDirectories", m.other);
    ServiceSetDouble(e, result, "otherFiles", m.regular);
    ServiceSetDouble(e, result, "directories", m.descendants.size());
    ServiceSetDouble(e, result, "barriers", m.barrier);
    ServiceSetDouble(e, result, "successfulBarriers", m.seal);
    ServiceSetDouble(e, result, "barrierNs", m.barrier_ns);
    ServiceSetDouble(e, result, "preparationNs", m.end ? m.end - m.start : 0);
    return result;
  });
  napi_set_named_property(env, global, "__v3observer", observer);
}
