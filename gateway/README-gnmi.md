# omnid-gnmi — regeneration recipe

The gNMI protobuf bindings under `src/proto/` are VENDORED: generated
once and committed, so the OpenBSD target never needs `protoc` or the
prost/tonic codegen toolchain.

To regenerate (only if the gNMI spec changes):

    mkdir -p proto/github.com/openconfig/gnmi/proto/gnmi
    mkdir -p proto/github.com/openconfig/gnmi/proto/gnmi_ext
    curl -L -o proto/github.com/openconfig/gnmi/proto/gnmi/gnmi.proto \
        https://raw.githubusercontent.com/openconfig/gnmi/master/proto/gnmi/gnmi.proto
    curl -L -o proto/github.com/openconfig/gnmi/proto/gnmi_ext/gnmi_ext.proto \
        https://raw.githubusercontent.com/openconfig/gnmi/master/proto/gnmi_ext/gnmi_ext.proto

    # build.rs:
    #   tonic_build::configure()
    #       .build_server(true).build_client(true).out_dir("gen")
    #       .compile_protos(
    #           &["proto/github.com/openconfig/gnmi/proto/gnmi/gnmi.proto"],
    #           &["proto"])
    #       .unwrap();

    cargo run   # with tonic-build 0.12 / prost-build 0.13 + protoc

    cp gen/gnmi.rs gen/gnmi_ext.rs  ../src/proto/

Version pinning matters: the generated code targets tonic 0.12 /
prost 0.13 — keep gateway/Cargo.toml in sync when regenerating.

# Paths (the omnid-native schema)

gNMI paths are vendor-defined; omnid does not pretend to be
OpenConfig-complete. The schema is the omnid model:

    Get:       /config /candidate /status /log[/N] /history /audit
               ( / or /* for the full snapshot)
    Set:       replace|update /config <toml text>
    Subscribe: /events (structured event log, ~1s), any Get path
               (sampled at the subscription interval)

Reads never disclose secret values (the daemon redacts embedded
secret fields). Set pushes land as `load` + `commit --confirm N` —
the push auto-reverts in N seconds unless confirmed, which is the
entire point of programmatic network config.
