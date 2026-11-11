//! Vendored gNMI protobuf bindings (openconfig/gnmi proto,
//! generated with tonic-build 0.12 / prost-build 0.13 and committed
//! so the OpenBSD target never needs protoc). Regenerate with the
//! recipe in gateway/README-gnmi.md if the proto changes.
pub mod gnmi;
pub mod gnmi_ext;
