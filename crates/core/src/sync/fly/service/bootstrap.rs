//! Closed configuration observation for the inert bootstrap phase.
//!
//! This is consumed by the existing read-only target observation, not an
//! admission constructor. Matching configuration does not prove an accepted
//! image build, app-secret/credential isolation, fresh receiver identity, OIDC,
//! original exec capture or retirement. Those remain independently unverified.
//!
//! The fixed init is the image's reviewed OS sleep executable, never a shell,
//! wrapper, publisher process or caller-selected command. A production image
//! must still accept its executable/loader and this exact configuration before
//! dispatch; an artifact build or native fixture does not grant that acceptance.
//! Provider fields: https://github.com/superfly/fly-go/blob/main/machine_types.go
use serde::{de, Deserialize, Deserializer};
use std::fmt;

pub(super) const PROFILE: &str = "revealfleet-inert-bootstrap/v1";

/// Serde structs can also decode positional arrays. Provider records must be
/// JSON objects, including empty objects, with duplicate/unknown keys rejected
/// by the inner closed struct. This wrapper never retains arbitrary values.
#[derive(Default)]
struct Object<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor<T>(std::marker::PhantomData<T>);
        impl<'de, T: Deserialize<'de>> de::Visitor<'de> for Visitor<T> {
            type Value = Object<T>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON object")
            }

            fn visit_map<A: de::MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                T::deserialize(de::value::MapAccessDeserializer::new(map)).map(Object)
            }
        }
        deserializer.deserialize_map(Visitor(std::marker::PhantomData))
    }
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyObject {}

#[derive(Default)]
struct EmptySequence;

impl<'de> Deserialize<'de> for EmptySequence {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> de::Visitor<'de> for Visitor {
            type Value = EmptySequence;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an empty sequence")
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                if seq.next_element::<de::IgnoredAny>()?.is_some() {
                    return Err(de::Error::custom("bootstrap sequence must be empty"));
                }
                Ok(EmptySequence)
            }
        }
        deserializer.deserialize_seq(Visitor)
    }
}

// Derived unit enums also accept externally tagged JSON objects. Decode the
// provider's literal string domain first, without retaining arbitrary values.
macro_rules! fixed_strings {
    ($($name:ident => [$($literal:literal),+];)+) => {$(
        struct $name;

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                match String::deserialize(deserializer)?.as_str() {
                    $($literal)|+ => Ok(Self),
                    _ => Err(de::Error::custom("unsupported bootstrap string")),
                }
            }
        }
    )+};
}

fixed_strings! {
    SleepCommand => ["/usr/bin/sleep"];
    SleepArgument => ["infinity"];
    NoRestart => ["no"];
    NeverPersist => ["never"];
    CpuKind => ["shared", "performance"];
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Init {
    #[serde(rename = "exec")]
    _exec: (SleepCommand, SleepArgument),
    #[serde(default, rename = "entrypoint")]
    _entrypoint: EmptySequence,
    #[serde(default, rename = "cmd")]
    _cmd: EmptySequence,
    #[serde(default, rename = "kernel_args")]
    _kernel_args: EmptySequence,
    #[serde(default)]
    tty: bool,
    #[serde(default)]
    swap_size_mb: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Restart {
    #[serde(rename = "policy")]
    _policy: NoRestart,
    #[serde(default)]
    max_retries: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rootfs {
    #[serde(rename = "persist")]
    _persist: NeverPersist,
    #[serde(default, rename = "size_gb")]
    _size_gb: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Guest {
    #[serde(rename = "cpu_kind")]
    _cpu_kind: CpuKind,
    #[serde(rename = "cpus")]
    _cpus: std::num::NonZeroU32,
    #[serde(rename = "memory_mb")]
    _memory_mb: std::num::NonZeroU32,
    #[serde(default, rename = "max_memory_mb")]
    _max_memory_mb: u32,
    #[serde(default, rename = "persist_rootfs")]
    _persist_rootfs: Option<NeverPersist>,
    #[serde(default, rename = "kernel_args")]
    _kernel_args: EmptySequence,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Mount {
    #[serde(rename = "volume")]
    _volume: String,
    #[serde(rename = "path")]
    _path: String,
    #[serde(default, rename = "encrypted")]
    _encrypted: bool,
    #[serde(default, rename = "size_gb")]
    _size_gb: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Configuration {
    // Identity, digest and exact single custody mount are checked by the caller.
    #[serde(rename = "image")]
    _image: String,
    #[serde(rename = "mounts")]
    _mounts: Vec<Object<Mount>>,
    init: Object<Init>,
    restart: Object<Restart>,
    #[serde(rename = "rootfs")]
    _rootfs: Object<Rootfs>,
    #[serde(default, rename = "guest")]
    _guest: Option<Object<Guest>>,
    #[serde(default, rename = "env")]
    _env: Object<EmptyObject>,
    #[serde(default, rename = "metadata")]
    _metadata: Object<EmptyObject>,
    #[serde(default, rename = "dns")]
    _dns: Object<EmptyObject>,
    #[serde(default, rename = "checks")]
    _checks: Object<EmptyObject>,
    #[serde(default, rename = "services")]
    _services: EmptySequence,
    #[serde(default, rename = "processes")]
    _processes: EmptySequence,
    #[serde(default, rename = "containers")]
    _containers: EmptySequence,
    #[serde(default, rename = "files")]
    _files: EmptySequence,
    #[serde(default, rename = "volumes")]
    _volumes: EmptySequence,
    #[serde(default, rename = "statics")]
    _statics: EmptySequence,
    #[serde(default, rename = "standbys")]
    _standbys: EmptySequence,
    #[serde(default)]
    schedule: String,
    #[serde(default)]
    auto_destroy: bool,
}

#[derive(Deserialize)]
struct Observation {
    config: Object<Configuration>,
}

/// Decode the bounded raw provider response again through the closed bootstrap
/// shape. Unsupported fields/defaults make this observation false, without
/// retaining or exposing arbitrary config values. General target observation
/// may still match; every authority status remains held/unverified either way.
pub(super) fn matches(bytes: &[u8]) -> bool {
    serde_json::from_slice::<Object<Observation>>(bytes).is_ok_and(|observation| {
        let config = observation.0.config.0;
        !config.init.0.tty
            && config.init.0.swap_size_mb == 0
            && config.restart.0.max_retries == 0
            && config.schedule.is_empty()
            && !config.auto_destroy
    })
}
