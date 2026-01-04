-- Installation Instructions
--
-- 1. Copy the meshtastic/ directory to the plugins/ directory of your "personal configuration folder".
--   See: https://www.wireshark.org/docs/wsug_html_chunked/ChAppFilesConfigurationSection.html
--   (you may need to create the plugins/ directory)
--   E.g. C:\Users\Dade\AppData\Roaming\Wireshark\plugins\meshtastic
-- 2. Open Wireshark.
-- 3. Edit > Preferences > Protocols > ProtoBuf
--   4. Check "Load .proto files on startup."
--   5. Check "Dissect protobuf fields as Wireshark fields."
--   6. Click "Edit..." next to "Protobuf search paths".
--     7. Add the plugins/meshtastic/protobuf/ directory.
--     8. Check "Load all files" next to new entry.
-- 9. Save and close preferences.
-- 10. Open .pcap file.

local info = {
    version = "2.0",
    author = "exploitee.rs, suteny0r",
    description = "Meshtastic packet dissector with LoRa and UDP support",
};
set_plugin_info(info);

local ciphermode = require("meshtastic.aeslua.ciphermode");
local protobuf_dissector = Dissector.get("protobuf");
local ip_dissector = Dissector.get("ip");
local names_table = {};
local packets_table = {};


local function string_to_bytearray(str)
    local ba = ByteArray.new()
    ba:set_size(#str)
    for i = 1, #str do
        ba:set_index(i - 1, string.byte(str, i))
    end
    return ba
end


local function base64_to_bytearray(str)
    return string_to_bytearray(str):base64_decode()
end


local function get_crypto_key(key_base64_str)
    -- From /meshtastic/firmware/src/mesh/Channels.cpp
    local default_psk = {
        0xd4, 0xf1, 0xbb, 0x3a, 0x20, 0x29, 0x07, 0x59,
        0xf0, 0xbc, 0xff, 0xab, 0xcf, 0x4e, 0x69, 0x01
    };

    local user_key = base64_to_bytearray(key_base64_str);

    if user_key:len() == 0 then
        -- Encryption disabled.
        return {};
    elseif (user_key:len() == 1) then
        -- Key is the default key with its last byte incremented by the user key.
        local key = default_psk;
        key[#key] = key[#key] + (user_key:int() - 1);
        return key;
    elseif (user_key:len() <= 16) then
        local key = user_key;
        key:set_size(16);
        local key_table = {}
        for i = 1, 16 do
            key_table[i] = key:get_index(i - 1)
        end
        return key_table
    elseif (user_key:len() <= 32) then
        local key = user_key;
        key:set_size(32);
        local key_table = {}
        for i = 1, 32 do
            key_table[i] = key:get_index(i - 1)
        end
        return key_table
    end
    error("Error: Meshtastic channel key (set in Wireshark Preferences) is longer than 32 bytes")
end


local function get_crypto_iv(packet_id_range, from_range)
    local iv = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    for i = 1, 4 do
        iv[i] = packet_id_range:bytes():get_index(i - 1);
        iv[i + 8] = from_range:bytes():get_index(i - 1);
    end
    return iv;
end


-- Protocol for the outer packet. Invoked when the syncword in the LoRaTap header is 0x2b.
local proto_meshtastic = Proto.new("meshtastic", "Meshtastic");
proto_meshtastic.prefs.crypto_key = Pref.string("Primary channel encryption key (base64)", "AQ==");
local p = proto_meshtastic;
p.fields.to = ProtoField.uint32("meshtastic.to", "Destination node", base.HEX);
local f_to = Field.new("meshtastic.to");
p.fields.from = ProtoField.uint32("meshtastic.from", "Sender node", base.HEX);
local f_from = Field.new("meshtastic.from");
p.fields.id = ProtoField.uint32("meshtastic.id", "Packet ID", base.HEX);
p.fields.flags = ProtoField.uint8("meshtastic.flags", "Flags", base.HEX);
p.fields.hop_limit = ProtoField.uint8("meshtastic.flags.hop_limit", "Hop limit (remaining hops)", base.DEC, nil, 0x07);
p.fields.hop_start = ProtoField.uint8("meshtastic.flags.hop_start", "Hop limit (original)", base.DEC, nil, 0xE0);
p.fields.want_ack = ProtoField.bool("meshtastic.flags.want_ack", "ACK requested", 8, nil, 0x08);
p.fields.via_mqtt = ProtoField.bool("meshtastic.flags.via_mqtt", "Path included MQTT", 8, nil, 0x10);
p.fields.channel = ProtoField.uint8("meshtastic.channel_hash", "Channel hash", base.HEX);
p.fields.next_hop = ProtoField.uint8("meshtastic.next_hop", "Next hop node (unused)", base.HEX);
p.fields.relay_node = ProtoField.uint8("meshtastic.relay_node", "Relay node (unused)", base.HEX);
p.fields.payload = ProtoField.protocol("meshtastic.payload", "Payload", base.NONE);
p.fields.payload_decrypted = ProtoField.protocol("meshtastic.payload.decrypted", "Decrypted (using key in preferences)", base.NONE);
p.fields.portnum = ProtoField.int32("meshtastic.payload.portnum", "Portnum", base.DEC, {
    [1]="TEXT_MESSAGE_APP",
    [2]="REMOTE_HARDWARE_APP",
    [3]="POSITION_APP",
    [4]="NODEINFO_APP",
    [5]="ROUTING_APP",
    [6]="ADMIN_APP",
    [7]="TEXT_MESSAGE_COMPRESSED_APP",
    [8]="WAYPOINT_APP",
    [9]="AUDIO_APP",
    [10]="DETECTION_SENSOR_APP",
    [32]="REPLY_APP",
    [33]="IP_TUNNEL_APP",
    [34]="PAXCOUNTER_APP",
    [64]="SERIAL_APP",
    [65]="STORE_FORWARD_APP",
    [66]="RANGE_TEST_APP",
    [67]="TELEMETRY_APP",
    [68]="ZPS_APP",
    [69]="SIMULATOR_APP",
    [70]="TRACEROUTE_APP",
    [71]="NEIGHBORINFO_APP",
    [72]="ATAK_PLUGIN",
    [73]="MAP_REPORT_APP",
    [256]="PRIVATE_APP",
    [257]="ATAK_FORWARDER",
});
p.experts.malformed = ProtoExpert.new("meshtastic.malformed", "Invalid meshtastic.Data proto", expert.group.MALFORMED, expert.severity.ERROR);
p.experts.duplicate = ProtoExpert.new("meshtastic.duplicate", "Duplicate of an earlier packet", expert.group.PROTOCOL, expert.severity.NOTE);
-- Reuse this status field from eth so that built-in packet coloring rules for status will apply:
p.fields.status = ProtoField.uint8("eth.fcs.status", "Status");


-- Sub-protocol for the payload, chained to the protobuf dissector, which is invoked by the outer protocol.
local proto_meshtastic_payload = Proto.new("meshtastic_data_payload", "meshtastic_data_payload");
proto_meshtastic_payload.fields.text = ProtoField.string("meshtastic.payload.text", "Text message", base.UNICODE);
-- The protobuf dissector only defines its fields after it has already run. To
-- avoid undefined field errors, create placeholder fields with the same types
-- that will be overwritten later by the protobuf dissector. These Fields will
-- actually read data created by the protobuf dissector, not proto_meshtastic.
proto_meshtastic_payload.fields._dontuse1 = ProtoField.int32("pbf.meshtastic.Data.portnum", "portnum", base.DEC);
local f_proto_meshtastic_Data_portnum = Field.new("pbf.meshtastic.Data.portnum");
proto_meshtastic_payload.fields._dontuse2 = ProtoField.string("pbf.meshtastic.User.long_name", "long_name", base.NONE);
local f_proto_meshtastic_User_long_name = Field.new("pbf.meshtastic.User.long_name");


-- Protocol to hold a sub-dissector that relabels packets with source/destination node names
-- collected from NODEINFO messages.
local proto_post_names = Proto.new("meshtastic_names", "meshtastic_names");
function proto_post_names.dissector(tvb, pinfo, treeitem)
    local src_name = names_table[tostring(pinfo.cols.src)];
    if src_name ~= nil then
        pinfo.cols.src:append(" (" .. src_name .. ")");
    end
    local dst_name = names_table[tostring(pinfo.cols.dst)];
    if dst_name ~= nil then
        pinfo.cols.dst:append(" (" .. dst_name .. ")");
    end
end
register_postdissector(proto_post_names);


function proto_meshtastic.init()
    names_table = {};
    packets_table = {};
end


function proto_meshtastic.dissector(tvb, pinfo, treeitem)
    pinfo.cols.protocol:set('Meshtastic');

    local subtree = treeitem:add(proto_meshtastic, tvb());
    local pos = 0;

    -- To
    subtree:add_le(p.fields.to, tvb(pos, 4));
    pos = pos + 4;
    pinfo.cols.dst:set(f_to().display);
    if f_to().value == 0xffffffff then
        pinfo.cols.dst:append(' (broadcast)');
    end

    -- From
    local from_range = tvb(pos, 4);
    subtree:add_le(p.fields.from, from_range);
    pos = pos + 4;
    pinfo.cols.src:set(f_from().display);

    -- Packet ID
    local packet_id_range = tvb(pos, 4);
    subtree:add_le(p.fields.id, packet_id_range);
    local idstr = packet_id_range:bytes():tohex();
    if packets_table[idstr] == nil then
        packets_table[idstr] = pinfo.number;
    else
        -- A packet with the same ID was found in a different frame.
        local is_dup = packets_table[idstr] ~= pinfo.number;
        if is_dup then subtree:add_proto_expert_info(p.experts.duplicate) end;
    end
    pos = pos + 4;

    -- Header fields (hops, ack, mqtt)
    local flag_byte = tvb(pos, 1);
    pos = pos + 1;
    local flags = subtree:add(p.fields.flags, flag_byte)
    flags:add(p.fields.hop_limit, flag_byte);
    flags:add(p.fields.hop_start, flag_byte);
    flags:add(p.fields.want_ack, flag_byte);
    flags:add(p.fields.via_mqtt, flag_byte);

    -- Channel hash
    subtree:add(p.fields.channel, tvb(pos, 1));
    pos = pos + 1;

    -- (Unused) next hop
    subtree:add(p.fields.next_hop, tvb(pos, 1));
    pos = pos + 1;

    -- (Unused) relay node
    subtree:add(p.fields.relay_node, tvb(pos, 1));
    pos = pos + 1;

    -- Encrypted payload bytes
    local payload_tvb = tvb(pos);
    local payload_tree = subtree:add(p.fields.payload, payload_tvb);
    payload_tree:set_text("Payload: " .. payload_tvb:len() .. " bytes");
    
    -- Decrypted payload (meshtastic.Data protobuf)
    local protobuf_tree;
    local protobuf_tvb;
    local data_bytearray = tvb(pos):bytes();
    local data_size = data_bytearray:len();
    data_bytearray:set_size(256);  -- Zero-pad before decrypting.
    local key = get_crypto_key(proto_meshtastic.prefs.crypto_key);
    if #key > 0 then
        local iv = get_crypto_iv(packet_id_range, from_range);
        local decrypted = string.sub(ciphermode.decryptString(key, data_bytearray:raw(), ciphermode.decryptCTR, iv), 1, data_size);
        protobuf_tvb = string_to_bytearray(decrypted):tvb("Decrypted payload");
        protobuf_tree = payload_tree:add(p.fields.payload_decrypted, protobuf_tvb());
    else
        -- Channel doesn't have a decryption key, skip decryption.
        protobuf_tvb = payload_tvb;
        protobuf_tree = payload_tree;
    end
    pinfo.private["pb_msg_type"] = "message,meshtastic.Data";
    -- Call protobuf dissector, including proto_meshtastic_payload on the "payload" bytes field of the protobuf.
    pcall(Dissector.call, protobuf_dissector, protobuf_tvb, pinfo, protobuf_tree);

    -- Portnum (field decoded by proto_meshtastic_payload)
    local portnum = f_proto_meshtastic_Data_portnum();
    if portnum ~= nil then
        subtree:add(p.fields.portnum, portnum.value);
        pinfo.cols.dst_port = portnum.value;
    else
        protobuf_tree:add_tvb_expert_info(p.experts.malformed, protobuf_tvb);
        protobuf_tree:add(p.fields.status, 0):set_hidden(true);
        pinfo.cols.info:set("Malformed meshtastic.Data protobuf");
    end

    return pos
end
DissectorTable.get("loratap.syncword"):add(0x2b, proto_meshtastic);


-- Separate dissector for UDP which uses protobuf MeshPacket format
local proto_meshtastic_udp = Proto.new("meshtastic_udp", "Meshtastic UDP");
proto_meshtastic_udp.fields.portnum = ProtoField.int32("meshtastic.udp.portnum", "Portnum", base.DEC);
proto_meshtastic_udp.experts.malformed = ProtoExpert.new("meshtastic.udp.malformed", "Invalid meshtastic.Data proto", expert.group.MALFORMED, expert.severity.ERROR);
proto_meshtastic_udp.experts.duplicate = ProtoExpert.new("meshtastic.udp.duplicate", "Duplicate of an earlier packet", expert.group.PROTOCOL, expert.severity.NOTE);

-- Create placeholder fields for MeshPacket protobuf fields
proto_meshtastic_udp.fields._mp_from = ProtoField.uint32("pbf.meshtastic.MeshPacket.from", "from", base.HEX);
proto_meshtastic_udp.fields._mp_to = ProtoField.uint32("pbf.meshtastic.MeshPacket.to", "to", base.HEX);
proto_meshtastic_udp.fields._mp_id = ProtoField.uint32("pbf.meshtastic.MeshPacket.id", "id", base.HEX);
proto_meshtastic_udp.fields._mp_encrypted = ProtoField.bytes("pbf.meshtastic.MeshPacket.encrypted", "encrypted");
proto_meshtastic_udp.fields._mp_payload = ProtoField.bytes("pbf.meshtastic.Data.payload", "payload");
local f_mp_from = Field.new("pbf.meshtastic.MeshPacket.from");
local f_mp_to = Field.new("pbf.meshtastic.MeshPacket.to");
local f_mp_id = Field.new("pbf.meshtastic.MeshPacket.id");
local f_mp_encrypted = Field.new("pbf.meshtastic.MeshPacket.encrypted");
local f_mp_payload = Field.new("pbf.meshtastic.Data.payload");

function proto_meshtastic_udp.dissector(tvb, pinfo, treeitem)
    pinfo.cols.protocol:set('Meshtastic');

    local subtree = treeitem:add(proto_meshtastic_udp, tvb());

    -- Parse as protobuf MeshPacket
    pinfo.private["pb_msg_type"] = "message,meshtastic.MeshPacket";
    pcall(Dissector.call, protobuf_dissector, tvb, pinfo, subtree);

    -- Extract fields from protobuf
    local mp_from = f_mp_from();
    local mp_to = f_mp_to();
    local mp_id = f_mp_id();
    local mp_encrypted = f_mp_encrypted();

    -- Set source/destination columns
    local src_str = nil;
    local dst_str = nil;
    if mp_from then
        src_str = string.format("0x%08x", mp_from.value);
        pinfo.cols.src:set(src_str);
    end
    if mp_to then
        dst_str = string.format("0x%08x", mp_to.value);
        pinfo.cols.dst:set(dst_str);
        if mp_to.value == 0xffffffff then
            pinfo.cols.dst:append(' (broadcast)');
        end
    end

    -- Duplicate packet detection
    if mp_id then
        local idstr = string.format("%08x", mp_id.value);
        if packets_table[idstr] == nil then
            packets_table[idstr] = pinfo.number;
        else
            local is_dup = packets_table[idstr] ~= pinfo.number;
            if is_dup then subtree:add_proto_expert_info(proto_meshtastic_udp.experts.duplicate) end;
        end
    end

    -- If we have encrypted data and a key, decrypt it
    if mp_encrypted and mp_from and mp_id then
        local key = get_crypto_key(proto_meshtastic.prefs.crypto_key);
        if #key > 0 then
            -- Build IV from packet id and from
            local iv = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
            local id_val = mp_id.value;
            local from_val = mp_from.value;
            -- Pack as little-endian
            for i = 0, 3 do
                iv[i + 1] = bit.band(bit.rshift(id_val, i * 8), 0xff);
                iv[i + 9] = bit.band(bit.rshift(from_val, i * 8), 0xff);
            end

            local encrypted_bytes = mp_encrypted.range:bytes();
            local data_size = encrypted_bytes:len();
            encrypted_bytes:set_size(256);

            local decrypted = string.sub(ciphermode.decryptString(key, encrypted_bytes:raw(), ciphermode.decryptCTR, iv), 1, data_size);
            local protobuf_tvb = string_to_bytearray(decrypted):tvb("Decrypted payload");

            local dec_tree = subtree:add(p.fields.payload_decrypted, protobuf_tvb());
            pinfo.private["pb_msg_type"] = "message,meshtastic.Data";
            pcall(Dissector.call, protobuf_dissector, protobuf_tvb, pinfo, dec_tree);

            local portnum = f_proto_meshtastic_Data_portnum();
            if portnum ~= nil then
                subtree:add(proto_meshtastic_udp.fields.portnum, portnum.value);
                local portnum_name = string.match(portnum.display, "[a-zA-Z0-9_]*");
                pinfo.cols.info:set("[" .. portnum_name .. "]");

                -- Handle specific portnums for better display
                local payload_field = f_mp_payload();
                if payload_field then
                    local payload_tvb = payload_field.range:tvb("Payload");
                    if portnum.value == 1 then
                        -- TEXT_MESSAGE_APP
                        local text = payload_tvb():string(ENC_UTF_8);
                        pinfo.cols.info:set("Text message: \"" .. text .. "\"");
                    elseif portnum.value == 4 then
                        -- NODEINFO_APP
                        local long_name = f_proto_meshtastic_User_long_name();
                        if long_name and src_str then
                            pinfo.cols.info:set(src_str .. " is \"" .. long_name.value .. "\"");
                            names_table[src_str] = long_name.value;
                        end
                    end
                end
            else
                subtree:add_proto_expert_info(proto_meshtastic_udp.experts.malformed);
                pinfo.cols.info:set("Malformed meshtastic.Data protobuf");
            end
        else
            pinfo.cols.info:set("Encrypted (no key configured)");
        end
    end

    -- Append node names to src/dst if known
    if src_str and names_table[src_str] then
        pinfo.cols.src:append(" (" .. names_table[src_str] .. ")");
    end
    if dst_str and names_table[dst_str] then
        pinfo.cols.dst:append(" (" .. names_table[dst_str] .. ")");
    end
end

DissectorTable.get("udp.port"):add(4403, proto_meshtastic_udp);


function call_protobuf(msg_name, tvb, pinfo, treeitem)
    pinfo.private["pb_msg_type"] = "message," .. msg_name;
    pcall(Dissector.call, protobuf_dissector, tvb, pinfo, treeitem);
end


function proto_meshtastic_payload.dissector(tvb, pinfo, treeitem)
    local portnum = f_proto_meshtastic_Data_portnum().value;
    pinfo.cols.info:set("[" .. string.match(f_proto_meshtastic_Data_portnum().display, "[a-zA-Z0-9_]*") .. "]");

    if portnum == 1 then
        treeitem:add(proto_meshtastic_payload.fields.text, tvb());
        pinfo.cols.info:set("Text message: \"" .. tvb():string(ENC_UTF_8) .. "\"");
    elseif portnum == 4 then
        call_protobuf("meshtastic.User", tvb, pinfo, treeitem);
        pinfo.cols.info:clear();
        pinfo.cols.info:set(f_from().display .. " is \"" .. f_proto_meshtastic_User_long_name().value .. "\"");
        pinfo.cols.info:fence();  -- This doesn't seem to work (Protobuf dissector appends junk), but at least we tried...
        names_table[tostring(pinfo.cols.src)] = f_proto_meshtastic_User_long_name().value;
    elseif portnum == 2 then
        call_protobuf("meshtastic.HardwareMessage", tvb, pinfo, treeitem);
    elseif portnum == 3 then
        call_protobuf("meshtastic.Position", tvb, pinfo, treeitem);
    elseif portnum == 5 then
        call_protobuf("meshtastic.Routing", tvb, pinfo, treeitem);
    elseif portnum == 6 then
        call_protobuf("meshtastic.AdminMessage", tvb, pinfo, treeitem);
    elseif portnum == 7 then
        treeitem:add("(unishox2 compressed data)");
    elseif portnum == 8 then
        call_protobuf("meshtastic.Waypoint", tvb, pinfo, treeitem);
    elseif portnum == 9 then
        treeitem:set_text("(codec2 audio frames)");
    elseif portnum == 10 then
        treeitem:add(proto_meshtastic_payload.fields.text, tvb());
    elseif portnum == 32 then
        treeitem:add(proto_meshtastic_payload.fields.text, tvb());
    elseif portnum == 33 then
        -- TODO: Untested. IP traffic tunneled over mesh using https://github.com/meshtastic/python/.
        pcall(Dissector.call, ip_dissector, tvb, pinfo, treeitem);
    elseif portnum == 34 then
        call_protobuf("meshtastic.Paxcount", tvb, pinfo, treeitem);
    elseif portnum == 64 then
        treeitem:set_text("(binary data)");
    elseif portnum == 65 then
        call_protobuf("meshtastic.StoreAndForward", tvb, pinfo, treeitem);
    elseif portnum == 66 then
        treeitem:add(proto_meshtastic_payload.fields.text, tvb());
    elseif portnum == 67 then
        call_protobuf("meshtastic.Telemetry", tvb, pinfo, treeitem);
    elseif portnum == 68 then
        treeitem:set_text("(https://github.com/a-f-G-U-C/Meshtastic-ZPS?tab=readme-ov-file#message-format-details)");
    elseif portnum == 69 then
        -- Simulator use. Not sure what's in it but seems unlikely to actually be broadcast.
    elseif portnum == 70 then
        call_protobuf("meshtastic.RouteDiscovery", tvb, pinfo, treeitem);
    elseif portnum == 71 then
        call_protobuf("meshtastic.NeighborInfo", tvb, pinfo, treeitem);
    elseif portnum == 72 then
        call_protobuf("meshtastic.TAKPacket", tvb, pinfo, treeitem);
    elseif portnum == 73 then
        call_protobuf("meshtastic.MapReport", tvb, pinfo, treeitem);
    elseif portnum == 257 then
        treeitem:set_text("(https://github.com/paulmandal/libcotshrink)");
    elseif portnum >= 256 then
        treeitem:set_text("(PRIVATE_APP data)");
    end
end
DissectorTable.get("protobuf_field"):add("meshtastic.Data.payload", proto_meshtastic_payload.dissector);

