{
  "targets": [
    {
      "target_name": "native_control",
      "sources": [ "src/addon.cc" ],
      "cflags_cc!": [ "-fno-exceptions" ],
      "cflags_cc": [ "-std=c++17", "-fexceptions" ],
      "msvs_settings": {
        "VCCLCompilerTool": {
          "AdditionalOptions": [ "/std:c++17" ],
          "ExceptionHandling": 1
        }
      },
      "defines": [ "NAPI_VERSION=8" ],
      "configurations": {
        "Release": {
          "msvs_settings": {
            "VCCLCompilerTool": { "AdditionalOptions=": [] },
            "VCLibrarianTool": { "AdditionalOptions=": [] },
            "VCLinkerTool": {
              "AdditionalOptions=": [ "/Brepro", "/PDBALTPATH:%_PDB%" ]
            }
          }
        }
      },
      "conditions": [
        ["OS=='win'", { "libraries": [ "-ladvapi32" ] }],
        ["OS=='linux'", { "libraries": [ "-lacl" ] }]
      ]
    }
  ],
  "conditions": [
    ["OS=='linux' and target_arch=='x64'", {
      "targets": [
        {
          "target_name": "native_install_controller",
          "sources": [ "src/addon.cc" ],
          "cflags_cc!": [ "-fno-exceptions" ],
          "cflags_cc": [ "-std=c++17", "-fexceptions" ],
          "defines": [ "NAPI_VERSION=8", "GJC_INSTALL_SESSION_V3=1" ],
          "libraries": [ "-lacl" ]
        },
        {
          "target_name": "native_successor_controller",
          "sources": [ "src/addon.cc" ],
          "cflags_cc!": [ "-fno-exceptions" ],
          "cflags_cc": [ "-std=c++17", "-fexceptions", "-fstack-protector-strong" ],
          "ldflags": [ "-Wl,-z,relro,-z,now" ],
          "defines": [ "NAPI_VERSION=8", "GJC_SUCCESSOR_LOCKS=1" ],
          "libraries": [ "-lacl" ]
        }
      ]
    }],
    ["OS=='linux'", {
      "targets": [
        {
          "target_name": "service_host_state",
          "product_name": "service-host-state",
          "type": "executable",
          "product_extension": "",
          "sources": [ "src/service-host-state.cc" ],
          "cflags_cc!": [ "-fno-exceptions" ],
          "cflags_cc": [ "-std=c++17", "-fexceptions", "-fstack-protector-strong", "-fPIE" ],
          "ldflags": [ "-pie", "-Wl,-z,relro,-z,now,-z,noexecstack" ],
          "libraries": [ "-lacl" ]
        },
        {
          "target_name": "service_status_bridge",
          "product_name": "service-status-bridge",
          "type": "loadable_module",
          "product_extension": "node",
          "sources": [ "src/service-status-bridge.cc" ],
          "cflags_cc!": [ "-fno-exceptions" ],
          "cflags_cc": [ "-std=c++17", "-fexceptions", "-fstack-protector-strong" ],
          "ldflags": [ "-Wl,-z,relro,-z,now" ],
          "defines": [ "NAPI_VERSION=8" ]
        },
        {
          "target_name": "service_status_host",
          "product_name": "service-status-host",
          "type": "executable",
          "product_extension": "",
          "sources": [ "src/service-status-host.cc" ],
          "cflags_cc!": [ "-fno-exceptions" ],
          "cflags_cc": [ "-std=c++17", "-fexceptions", "-fstack-protector-strong" ],
          "ldflags": [ "-Wl,-z,relro,-z,now" ]
        }
      ]
    }]
  ]
}
