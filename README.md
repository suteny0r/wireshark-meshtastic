# Meshtastic Wireshark Dissector

A Wireshark Lua plugin for decoding and decrypting Meshtastic mesh network traffic.

## Features

- **LoRa packet dissection** - Decodes raw Meshtastic packets from LoRaTap captures (SDR)
- **UDP broadcast dissection** - Decodes Meshtastic packets from UDP port 4403 (network broadcast)
- **AES-CTR decryption** - Decrypts encrypted payloads using configurable channel keys
- **Protobuf parsing** - Full parsing of Meshtastic protobuf messages
- **Message type detection** - Identifies TEXT_MESSAGE, NODEINFO, POSITION, TELEMETRY, and other portnums
- **Node name resolution** - Learns node names from NODEINFO packets and displays them in src/dst columns
- **Duplicate detection** - Marks retransmitted packets
- **Text message display** - Shows text message content directly in the Info column

## Supported Capture Methods

| Method | Format | Port/Syncword |
|--------|--------|---------------|
| LoRaTap (SDR) | Raw binary | Syncword 0x2b |
| UDP Broadcast | Protobuf MeshPacket | UDP port 4403 |

## Installation

1. Copy the `meshtastic/` directory to the `plugins/` directory of Wireshark's personal configuration folder:
   - **Windows:** `C:\Users\YOUR_USERNAME\AppData\Roaming\Wireshark\plugins\meshtastic`
   - **macOS:** `/Users/YOUR_USERNAME/.config/wireshark/plugins/meshtastic`
   - **Linux:** `~/.config/wireshark/plugins/meshtastic`

   See: https://www.wireshark.org/docs/wsug_html_chunked/ChAppFilesConfigurationSection.html

2. Open Wireshark

3. Configure Protobuf support:
   - Go to **Edit > Preferences > Protocols > ProtoBuf**
   - Check **"Load .proto files on startup"**
   - Check **"Dissect protobuf fields as Wireshark fields"**
   - Click **"Edit..."** next to "Protobuf search paths"
   - Add the `plugins/meshtastic/protobufs/` directory
   - Check **"Load all files"** next to the new entry

4. Save preferences and restart Wireshark

## Setting the Channel Encryption Key

1. Go to **Edit > Preferences > Protocols > Meshtastic**

2. Enter the channel encryption key in **base64 format**

3. Save and restart Wireshark

### Common Keys

| Channel | Key |
|---------|-----|
| Default (LongFast, MediumFast, etc.) | `AQ==` |
| DEFCONnect | `OEu8wB3AItGBvza4YSHh+5a3LlW/dCJ+nWr7SNZMsaE=` |

You can find your channel key in the Meshtastic app under radio configuration.

## Troubleshooting

**"Malformed meshtastic.Data protobuf" error:**
- Wrong encryption key configured
- Packet is corrupted
- Packet is from a different channel

**Packets not being dissected:**
- Verify the plugin is loaded: Help > About Wireshark > Plugins
- Check that protobuf search paths are configured correctly
- Restart Wireshark after configuration changes

## Credits

- Original dissector by [exploitee.rs](https://exploitee.rs) / [hackerpager.net](https://hackerpager.net)
- AES-Lua implementation included for pure-Lua AES-CTR decryption

## License

See individual source files for license information.
