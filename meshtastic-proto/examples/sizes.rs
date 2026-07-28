//! Prints `size_of` for the generated message types.
//!
//! These types are held in task arenas and passed by value on targets with tens of
//! kilobytes of RAM, so their size is a design constraint rather than trivia — the
//! decision to keep the generated `MeshPacket` out of the wire send path came from
//! reading this output. Run with `cargo run --example sizes`.

use meshtastic_proto::meshtastic_::*;
macro_rules! p { ($($t:ty),* $(,)?) => { $( println!("{:>10}  {}", core::mem::size_of::<$t>(), stringify!($t)); )* } }
fn main() {
    println!("bytes  type");
    p!(
        MeshPacket,
        Data,
        MeshPacket_::PayloadVariant,
        User,
        Position,
        NodeInfo,
        Channel,
        ChannelSettings,
        AdminMessage,
        Config,
        ModuleConfig,
        LocalConfig,
        LocalModuleConfig,
        DeviceState,
        FromRadio,
        ToRadio,
        Telemetry,
        MyNodeInfo,
        NodeInfoLite,
        DeviceUIConfig,
        ChannelFile,
        BackupPreferences,
        ClientNotification,
        Routing,
        Waypoint,
        MqttClientProxyMessage
    );
}
