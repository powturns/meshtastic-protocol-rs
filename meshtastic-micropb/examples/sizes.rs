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
