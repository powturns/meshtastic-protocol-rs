//! Translate Meshtastic's upstream nanopb `.options` files into `micropb-gen`
//! field configuration.
//!
//! nanopb declares fixed capacities per field, e.g.
//!
//! ```text
//! *Data.payload      max_size:233     # string/bytes byte capacity
//! *ChannelSet.settings   max_count:8  # repeated element count
//! *MeshPacket.hop_limit  int_size:8   # narrowed integer width
//! *macaddr           max_size:6       # name-only wildcard (any message)
//! ```
//!
//! Mapping to micropb (see [`micropb_gen::Config`]):
//! - `max_size`  → `max_bytes` (byte capacity of a string/bytes value)
//! - `max_count` → `max_len`   (element capacity of a repeated field)
//! - `int_size`  → `int_size`  (8/16/32/64 → `IntSize`)
//!
//! For a **repeated** field the container length lives on the field itself
//! (`max_len`) while the per-element options (`max_bytes`, `int_size`) live on
//! the synthetic `.elem` path. Name-only wildcards (`*macaddr`) are resolved
//! against the actual `.proto` field set, filtered to fields the option can
//! sensibly apply to. Options with no capacity meaning (`fixed_length`,
//! `anonymous_oneof`, `type`) are ignored.
//!
//! The `.proto` field set is obtained from a real [`prost_types::FileDescriptorSet`]
//! produced by [`protox`] (a pure-Rust protobuf compiler), so field types,
//! `repeated` labels, and nested-message paths come from a proper parse rather
//! than ad-hoc text scanning. The nanopb `.options` files use a bespoke text
//! format with no standard parser, so those are still read directly.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use micropb_gen::config::IntSize;
use micropb_gen::{Config, Generator};
use prost_types::field_descriptor_proto::{Label, Type};
use prost_types::{DescriptorProto, FileDescriptorSet};

/// The capacity-relevant nanopb options for a single field pattern.
#[derive(Default, Clone, Copy)]
struct OptSet {
    /// nanopb `max_size` — byte capacity of a string/bytes value.
    max_size: Option<u32>,
    /// nanopb `max_count` — element capacity of a repeated field.
    max_count: Option<u32>,
    /// nanopb `int_size` in bits (8/16/32/64).
    int_size: Option<u32>,
}

impl OptSet {
    fn is_empty(&self) -> bool {
        self.max_size.is_none() && self.max_count.is_none() && self.int_size.is_none()
    }
}

/// The category of a field that matters for name-only wildcard relevance.
#[derive(PartialEq, Clone, Copy)]
enum Kind {
    /// `string` or `bytes` — accepts `max_size`.
    StringOrBytes,
    /// An integer scalar — accepts `int_size`.
    Integer,
    Other,
}

/// A field discovered from the descriptor set.
struct FieldInfo {
    /// Enclosing message path, e.g. `["Config", "LoRaConfig"]` (no package).
    msg_path: Vec<String>,
    name: String,
    kind: Kind,
    repeated: bool,
}

/// A concrete micropb target derived from a pattern.
struct Target {
    /// Fully-qualified micropb path, e.g. `.meshtastic.Data.payload`.
    path: String,
    repeated: bool,
}

/// Parse every `.options` file under `options_dir` and apply the resulting field
/// configuration to `generator`. `include` is the include root and `protos` the
/// proto files to compile (both used to derive the field set).
///
/// Returns the [`FileDescriptorSet`] the field set was derived from, so the
/// caller can feed the *same* parse to codegen rather than compiling the proto
/// set a second time.
pub(crate) fn apply(
    generator: &mut Generator,
    package: &str,
    options_dir: &str,
    include: &str,
    protos: &[&str],
) -> FileDescriptorSet {
    let opts = parse_options(Path::new(options_dir));
    let fds = compile_fdset(include, protos);
    let fields = flatten_fields(&fds, package);

    for (pattern, set) in &opts {
        if set.is_empty() {
            continue;
        }
        for target in resolve(pattern, package, set, &fields) {
            apply_one(generator, &target, set);
        }
    }

    fds
}

/// Read and merge all `.options` files, keyed by nanopb field pattern.
fn parse_options(dir: &Path) -> BTreeMap<String, OptSet> {
    let mut map: BTreeMap<String, OptSet> = BTreeMap::new();

    let mut files: Vec<_> = fs::read_dir(dir)
        .expect("read proto dir")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "options"))
        .collect();
    files.sort();

    for file in files {
        println!("cargo::rerun-if-changed={}", file.display());
        let text = fs::read_to_string(&file).expect("read .options");
        for line in text.lines() {
            // Strip trailing comments and skip blanks.
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let mut toks = line.split_whitespace();
            let Some(pattern) = toks.next() else {
                continue;
            };
            // nanopb patterns are prefixed with `*` (message-name wildcard).
            let pattern = pattern.trim_start_matches('*').to_string();

            let entry = map.entry(pattern).or_default();
            for kv in toks {
                let Some((key, val)) = kv.split_once(':') else {
                    continue;
                };
                match key {
                    "max_size" => entry.max_size = val.parse().ok(),
                    "max_count" => entry.max_count = val.parse().ok(),
                    "int_size" => entry.int_size = val.parse().ok(),
                    // fixed_length / anonymous_oneof / type / … carry no capacity.
                    _ => {}
                }
            }
        }
    }
    map
}

/// Compile the proto set with `protox`, a pure-Rust protobuf compiler.
///
/// This is the only parse of the `.proto` set: the resulting descriptor set both
/// drives the wildcard resolution below and is handed to `micropb-gen` for
/// codegen, so `protoc` is never invoked. `protox::compile` records source info,
/// which is what preserves proto comments as Rust doc comments.
///
/// The returned set contains **only** the requested files. `protox` also returns
/// every transitive import (`nanopb.proto` and, through it,
/// `google/protobuf/descriptor.proto`), whereas `protoc -o` omits imports unless
/// `--include_imports` is passed. Handing those extras to micropb-gen would
/// generate types for the descriptor schema itself — which fails to compile,
/// since `DescriptorProto` is recursive and a `heapless::Vec` cannot box it. The
/// imports are only needed to *resolve* nanopb's field options, never to emit
/// code, so they are dropped once parsing is done.
fn compile_fdset(include: &str, protos: &[&str]) -> FileDescriptorSet {
    // protox resolves file names against the include root, so pass names relative
    // to it — matching how they appear in `import` statements.
    let prefix = format!("{include}/");
    let rel: Vec<&str> = protos
        .iter()
        .map(|p| p.strip_prefix(&prefix).unwrap_or(p))
        .collect();

    let mut fds = protox::compile(&rel, [include]).expect("protox: failed to parse .proto set");

    let requested: BTreeSet<&str> = rel.iter().copied().collect();
    fds.file.retain(|f| requested.contains(f.name()));
    assert_eq!(
        fds.file.len(),
        requested.len(),
        "descriptor set should hold exactly the requested protos"
    );

    fds
}

/// Collects the micropb config paths of every generated **message** and **oneof**
/// in `package`.
///
/// These are exactly the types for which `no_debug_impl` suppresses micropb's
/// unconditional `Debug` derive — messages via the config, oneof enums because
/// micropb forces the same flag internally — and therefore exactly the types that
/// need a feature-gated `Debug` put back.
///
/// Hazzer structs and proto-enum newtypes are deliberately *absent*: micropb
/// derives `Debug` on those unconditionally regardless of the config, and
/// re-deriving it is a hard error (E0119). Their `Debug` is also the cheap kind — a
/// one-byte bitfield and an `i32` — whereas the expensive one, a message recursing
/// into its 233-byte payload, is what this gating exists to remove.
///
/// Synthetic oneofs (how proto3 encodes `optional`) are skipped: micropb lowers
/// those to plain optional fields, so configuring one would raise an "unused
/// configuration path" warning and break the zero-warning invariant.
pub(crate) fn derive_paths(fds: &FileDescriptorSet, package: &str) -> DerivePaths {
    fn walk(msg: &DescriptorProto, path: &mut Vec<String>, package: &str, out: &mut DerivePaths) {
        if msg.options.as_ref().and_then(|o| o.map_entry) == Some(true) {
            return;
        }
        path.push(msg.name().to_string());
        let prefix = format!(".{package}.{}", path.join("."));
        out.debuggable.push(prefix.clone());

        for (idx, oneof) in msg.oneof_decl.iter().enumerate() {
            let idx = i32::try_from(idx).expect("oneof count fits in i32");
            // A synthetic oneof wraps exactly one `proto3_optional` field.
            let synthetic = msg
                .field
                .iter()
                .filter(|f| f.oneof_index == Some(idx))
                .all(prost_types::FieldDescriptorProto::proto3_optional);
            if !synthetic {
                out.debuggable.push(format!("{prefix}.{}", oneof.name()));
            }
        }

        // A message's attributes propagate down to the types nested inside it, so
        // its hazzer and nested enums must be reset explicitly.
        //
        // Only emit the `._has` path when a hazzer will actually be generated;
        // configuring a path micropb never emits raises an "unused configuration
        // path" warning, and a build with zero of those is the invariant proving
        // every path here matches a real generated type.
        if has_hazzer(msg) {
            out.plain.push(format!("{prefix}._has"));
        }
        for en in &msg.enum_type {
            out.plain.push(format!("{prefix}.{}", en.name()));
        }

        for nested in &msg.nested_type {
            walk(nested, path, package, out);
        }
        path.pop();
    }

    let mut out = DerivePaths::default();
    for file in &fds.file {
        if file.package() != package {
            continue;
        }
        for en in &file.enum_type {
            out.plain.push(format!(".{package}.{}", en.name()));
        }
        for msg in &file.message_type {
            walk(msg, &mut Vec::new(), package, &mut out);
        }
    }
    out
}

/// Whether micropb will emit a `_Hazzer` presence bitfield for `msg`.
///
/// micropb tracks presence in a bitfield for any **singular** field that has
/// presence to track, which in this proto3-only set means either:
///
/// * the `optional` keyword on a scalar (`proto3_optional`), or
/// * a message-typed field — with no allocator there is no `Option<Box<T>>` to
///   represent absence, so the sub-message is stored inline and its presence
///   recorded in the bitfield. micropb's own doc comment on the generated struct
///   says as much: "tracking presence of optional *and message* fields".
///
/// Repeated fields carry their own length, and fields belonging to a real `oneof`
/// live in the oneof enum, so neither needs a bit.
///
/// This mirrors a decision made inside `micropb-gen` rather than reading it, so it
/// could drift if micropb changes that choice. The drift is *detected*, not silent:
/// predicting a hazzer that is not generated raises an "unused configuration path"
/// warning, and failing to predict one is an E0119 duplicate-`Debug` error under
/// `--features debug`. Both are build failures under the workspace gates.
fn has_hazzer(msg: &DescriptorProto) -> bool {
    msg.field.iter().any(|f| {
        if f.label() == Label::Repeated {
            return false;
        }
        // Fields of a real (non-synthetic) oneof are represented by the oneof enum.
        if let Some(idx) = f.oneof_index {
            let synthetic = msg
                .field
                .iter()
                .filter(|g| g.oneof_index == Some(idx))
                .all(prost_types::FieldDescriptorProto::proto3_optional);
            if !synthetic {
                return false;
            }
        }
        f.proto3_optional() || matches!(f.r#type(), Type::Message | Type::Group)
    })
}

/// Generated types split by whether micropb's unconditional `Debug` was removed.
#[derive(Default)]
pub(crate) struct DerivePaths {
    /// Messages and oneof enums — `Debug` was stripped, so gate it back on.
    pub(crate) debuggable: Vec<String>,
    /// Hazzers and proto-enum newtypes — `Debug` is unconditional and immovable,
    /// so these must *not* receive a second derive.
    pub(crate) plain: Vec<String>,
}

/// Flatten a descriptor set into a field list.
///
/// Only messages in `package` are kept (imported files such as the well-known
/// types and `nanopb.proto` are ignored). Map-entry synthetic messages are
/// skipped. Nested messages contribute their names to `msg_path`.
fn flatten_fields(fds: &FileDescriptorSet, package: &str) -> Vec<FieldInfo> {
    let mut out = Vec::new();
    for file in &fds.file {
        if file.package() != package {
            continue;
        }
        for msg in &file.message_type {
            walk_message(msg, &mut Vec::new(), &mut out);
        }
    }
    out
}

/// Recursively collect fields from a message and its nested messages.
fn walk_message(msg: &DescriptorProto, path: &mut Vec<String>, out: &mut Vec<FieldInfo>) {
    // Skip synthetic map-entry messages (no maps in Meshtastic, but be safe).
    if msg.options.as_ref().and_then(|o| o.map_entry) == Some(true) {
        return;
    }
    path.push(msg.name().to_string());
    for field in &msg.field {
        out.push(FieldInfo {
            msg_path: path.clone(),
            name: field.name().to_string(),
            kind: kind_of(field.r#type()),
            repeated: field.label() == Label::Repeated,
        });
    }
    for nested in &msg.nested_type {
        walk_message(nested, path, out);
    }
    path.pop();
}

/// Classify a field's proto type for wildcard relevance.
fn kind_of(ty: Type) -> Kind {
    match ty {
        Type::String | Type::Bytes => Kind::StringOrBytes,
        Type::Int32
        | Type::Int64
        | Type::Uint32
        | Type::Uint64
        | Type::Sint32
        | Type::Sint64
        | Type::Fixed32
        | Type::Fixed64
        | Type::Sfixed32
        | Type::Sfixed64 => Kind::Integer,
        _ => Kind::Other,
    }
}

/// Resolve a nanopb pattern to one or more concrete micropb targets.
///
/// nanopb patterns are suffix matches: `*LoRaConfig.tx_power` matches the field
/// whose fully-qualified name *ends with* `LoRaConfig.tx_power`, even though
/// `LoRaConfig` is actually nested inside `Config`. So both qualified and
/// name-only patterns are resolved against the field set, and the real (possibly
/// deeper) message path is used to build the micropb path.
fn resolve(pattern: &str, package: &str, set: &OptSet, fields: &[FieldInfo]) -> Vec<Target> {
    let segs: Vec<&str> = pattern.split('.').collect();
    let (field_name, msg_suffix) = segs.split_last().expect("pattern is non-empty");
    let name_only = msg_suffix.is_empty();

    let targets: Vec<Target> = fields
        .iter()
        .filter(|f| f.name == *field_name && ends_with(&f.msg_path, msg_suffix))
        // Name-only wildcards apply broadly, so guard them by field relevance;
        // an explicitly qualified pattern is trusted as authored.
        .filter(|f| !name_only || relevant(f, set))
        .map(|f| Target {
            path: format!(".{package}.{}.{}", f.msg_path.join("."), f.name),
            repeated: f.repeated,
        })
        .collect();

    // No fallback: we only emit paths derived from real descriptor fields, so a
    // clean build (no micropb "unused configuration path" warnings) proves every
    // emitted path matched a real proto element. Patterns that match nothing are
    // stale upstream options (e.g. a field since removed) and correctly do
    // nothing here.
    targets
}

/// Whether a name-only option can sensibly apply to `field`.
fn relevant(field: &FieldInfo, set: &OptSet) -> bool {
    let size_ok = set.max_size.is_some() && field.kind == Kind::StringOrBytes;
    let count_ok = set.max_count.is_some() && field.repeated;
    let int_ok = set.int_size.is_some() && field.kind == Kind::Integer;
    size_ok || count_ok || int_ok
}

/// Emit `configure` calls for a single resolved target.
fn apply_one(generator: &mut Generator, target: &Target, set: &OptSet) {
    if target.repeated {
        // Container length belongs to the field; element options to `.elem`.
        if let Some(count) = set.max_count {
            generator.configure(&target.path, Config::new().max_len(count));
        }
        let mut elem = Config::new();
        let mut has_elem = false;
        if let Some(bytes) = set.max_size {
            elem = elem.max_bytes(bytes);
            has_elem = true;
        }
        if let Some(size) = set.int_size.and_then(int_size) {
            elem = elem.int_size(size);
            has_elem = true;
        }
        if has_elem {
            generator.configure(&format!("{}.elem", target.path), elem);
        }
    } else {
        let mut cfg = Config::new();
        let mut any = false;
        if let Some(bytes) = set.max_size {
            cfg = cfg.max_bytes(bytes);
            any = true;
        }
        if let Some(size) = set.int_size.and_then(int_size) {
            cfg = cfg.int_size(size);
            any = true;
        }
        if any {
            generator.configure(&target.path, cfg);
        }
    }
}

/// Map a nanopb `int_size` (in bits) to micropb's [`IntSize`].
fn int_size(bits: u32) -> Option<IntSize> {
    match bits {
        8 => Some(IntSize::S8),
        16 => Some(IntSize::S16),
        32 => Some(IntSize::S32),
        64 => Some(IntSize::S64),
        _ => None,
    }
}

/// True when `path` ends with `suffix` segment-for-segment.
fn ends_with(path: &[String], suffix: &[&str]) -> bool {
    path.len() >= suffix.len()
        && path[path.len() - suffix.len()..]
            .iter()
            .zip(suffix)
            .all(|(a, b)| a == b)
}
