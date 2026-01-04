# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

This is a Wireshark Lua dissector plugin for decoding Meshtastic LoRa mesh networking protocol packets. It decrypts and parses Meshtastic radio traffic captured via LoRaTap.

## Architecture

### Main Components

- **meshtastic.lua**: Core dissector that registers with Wireshark's LoRaTap dissector table (syncword 0x2b). Handles:
  - Packet header parsing (to/from nodes, packet ID, flags, channel hash)
  - AES-CTR decryption of encrypted payloads using channel key from Wireshark preferences
  - Chains to Wireshark's built-in protobuf dissector for payload parsing
  - Port-number-based sub-dissection for different Meshtastic app types (text messages, position, nodeinfo, telemetry, etc.)
  - Duplicate packet detection and node name resolution from NODEINFO messages

- **aeslua/**: Pure Lua AES implementation (CTR mode used by Meshtastic)
  - `ciphermode.lua` - Entry point, provides `decryptString()` with CTR mode
  - `aes.lua` - Core AES encrypt/decrypt with key expansion
  - `gf.lua`, `util.lua`, `buffer.lua` - Supporting math and utilities

- **protobufs/**: Meshtastic protocol buffer definitions loaded by Wireshark's protobuf dissector

### Key Integration Points

- Registers on `DissectorTable.get("loratap.syncword"):add(0x2b, proto_meshtastic)` for LoRaTap captures
- Uses `Dissector.get("protobuf")` for payload parsing with `pinfo.private["pb_msg_type"]` context
- Registers payload sub-dissector on `protobuf_field` table for `meshtastic.Data.payload`

### Encryption Handling

Channel keys are configured in Wireshark Preferences > Protocols > Meshtastic. Key formats:
- Empty string: encryption disabled
- Single byte (e.g., "AQ=="): Uses default PSK with last byte modified
- 1-16 bytes: AES-128
- 17-32 bytes: AES-256

IV is constructed from packet_id (bytes 0-3) and from_node (bytes 8-11).

## Development Notes

- Plugin loads from Wireshark's personal configuration plugins folder
- Protobuf definitions must be configured in Wireshark Preferences > Protocols > ProtoBuf with "Load .proto files on startup" enabled
- Changes require Wireshark restart (no hot reload)
- Malformed packets (wrong key or corruption) display as protobuf parse errors
