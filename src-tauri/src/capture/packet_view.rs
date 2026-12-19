//! A readable view of one decoded game frame, for the capture-all log.
//!
//! The meter already has a parser for each frame type it understands. This
//! module turns those parser results into JSON, and leaves every other frame
//! as its original hex, so a capture can be read without knowing the protocol
//! by heart: known records are fields, unknown records are bytes to reverse.

use serde_json::{json, Value};

use super::stream_processor::read_varint;

/// One frame, classified. `known` when the meter has a category for its
/// opcode; `fields` when a parser could also read its body.
pub fn classify(packet: &[u8]) -> Value {
    let Some(opcode) = opcode(packet) else {
        return json!({ "kind": "unknown", "hex": hex(packet) });
    };
    let op = format!("{:02X} {:02X}", opcode[0], opcode[1]);
    let Some(category) = category(opcode) else {
        return json!({ "kind": "unknown", "opcode": op, "hex": hex(packet) });
    };
    let mut view = json!({ "kind": "known", "opcode": op, "category": category });
    if let Some(fields) = fields(packet, opcode) {
        view["fields"] = fields;
    } else {
        view["hex"] = json!(hex(packet));
    }
    view
}

fn opcode(packet: &[u8]) -> Option<[u8; 2]> {
    let len = read_varint(packet, 0);
    let at = usize::try_from(len.length).ok().filter(|&n| n > 0)?;
    packet.get(at..at + 2)?.try_into().ok()
}

/// The parser's name for a frame type it understands.
fn category(op: [u8; 2]) -> Option<&'static str> {
    if let Some((_, name)) = super::evidence_slice::ALLOWED_OPCODES.iter().find(|(known, _)| **known == op) {
        return Some(name);
    }
    Some(match op {
        [0x02, 0x38] => "skill cast",
        [0x35, 0x38] => "target",
        [0x47, 0x36] => "left view",
        [0x0A, 0x40] => "abyss pairing",
        [0x1B, 0x56] => "items gained",
        [0x1E, 0x56] => "loot dropped",
        [0x31, 0x8D] | [0x33, 0x8D] => "gather",
        [0x21, 0x57] | [0x23, 0x57] | [0x26, 0x57] | [0x28, 0x57] => "loot roll",
        [0x0A, 0x57] => "reward cards",
        [0x00, 0x56] | [0x05, 0x56] => "quick slots",
        [0x93, 0xE2] => "loadout",
        [0x90, 0xE2] => "preset switched",
        [0x00, 0x51] => "skills",
        [0x0F, 0x38] | [0x10, 0x38] => "skill change",
        [0x00, 0x39] => "specialities",
        [0x79, 0x56] | [0x7D, 0x56] | [0x72, 0x56] | [0x73, 0x56] => "titles and wings",
        [0x5B, 0x8D] | [0x5D, 0x8D] => "closet",
        [0xAF, 0x8A] | [0xB4, 0x8A] | [0xB1, 0x8A] | [0x96, 0xE2] => "pantheon",
        [0x00, 0x90] => "genus",
        [0x01, 0x91] => "boss map",
        [0x55, 0x8D] => "ranking",
        [0x07, 0xE3] | [0x05, 0xE3] => "abyss artifacts",
        [0x00, 0x8D] => "resources",
        [0x56, 0xE2] => "supply requests",
        [0x91, 0x56] => "black market",
        _ => return None,
    })
}

/// The fields a parser reads from this frame, when the opcode is one it
/// knows. Parsers are only called for their own opcode.
fn fields(packet: &[u8], op: [u8; 2]) -> Option<Value> {
    let value = match op {
        [0x2A, 0x38] | [0x2B, 0x38] | [0x2C, 0x38] | [0x4A, 0x36] | [0x49, 0x36]
        | [0x41, 0x36] | [0x45, 0x36] | [0x33, 0x36] => {
            serde_json::to_value(super::abnormal::parse(packet)?).ok()?
        }
        [0x02, 0x38] => serde_json::to_value(super::skill_cast::parse(packet)?).ok()?,
        [0x35, 0x38] => {
            let (target, of) = super::target::parse(packet)?;
            json!({ "target": target, "targetOf": of })
        }
        [0x47, 0x36] => json!({ "leftView": super::target::left_view(packet)? }),
        [0x0A, 0x40] => super::matchup::parse(packet)?.to_json(),
        [0x1B, 0x56] => json!(super::loot::item_entries(packet)?),
        [0x1E, 0x56] => json!(super::loot::drops(packet)?),
        [0x31, 0x8D] | [0x33, 0x8D] => json!(super::loot::gather(packet)?),
        [0x21, 0x57] | [0x23, 0x57] | [0x26, 0x57] | [0x28, 0x57] => {
            serde_json::to_value(super::loot_rolls::parse(packet)?).ok()?
        }
        [0x0A, 0x57] => json!(super::reward_cards::parse(packet)?),
        [0x00, 0x56] | [0x05, 0x56] | [0x93, 0xE2] | [0x90, 0xE2] => {
            serde_json::to_value(super::quick_slots::parse_record(packet)?).ok()?
        }
        [0x00, 0x51] => json!(super::skills::parse_levels(packet)?),
        [0x0F, 0x38] | [0x10, 0x38] => {
            serde_json::to_value(super::skills::parse_change(packet)?).ok()?
        }
        [0x00, 0x39] => json!(super::skills::parse_specialities(packet)?),
        [0x79, 0x56] | [0x7D, 0x56] | [0x72, 0x56] | [0x73, 0x56]
        | [0x5B, 0x8D] | [0x5D, 0x8D] | [0xAF, 0x8A] | [0xB4, 0x8A] | [0xB1, 0x8A]
        | [0x96, 0xE2] => serde_json::to_value(super::titles_wings::parse(packet)?).ok()?,
        [0x00, 0x90] => serde_json::to_value(super::genus::parse(packet)?).ok()?,
        [0x00, 0x8D] => serde_json::to_value(super::flight_power::parse(packet)?).ok()?,
        [0x01, 0x91] => {
            serde_json::to_value(super::boss_map::parse(packet, crate::clock::now_ms())?).ok()?
        }
        [0x55, 0x8D] => serde_json::to_value(super::rankings::parse(packet)?).ok()?,
        [0x07, 0xE3] | [0x05, 0xE3] => {
            serde_json::to_value(super::abyss_artifacts::parse(packet)?).ok()?
        }
        [0x56, 0xE2] => serde_json::to_value(super::supply_requests::parse(packet)?).ok()?,
        [0x91, 0x56] => serde_json::to_value(super::black_market::parse(packet)?).ok()?,
        _ => return None,
    };
    Some(value)
}

/// Walk a reassembled stream into frames and classify each one, opening LZ4
/// bundles. Unknown frames stay as hex inside their object.
pub fn classify_frames(buffer: &[u8]) -> (usize, Vec<Value>) {
    super::framing::new_read();
    let walk = super::framing::walk(buffer);
    let mut out = Vec::new();
    expand_walk(&walk, buffer, 0, &mut out);
    (walk.consumed, out)
}

fn expand(buffer: &[u8], depth: usize, out: &mut Vec<Value>) {
    let walk = super::framing::walk_inner(buffer);
    expand_walk(&walk, buffer, depth, out);
}

fn expand_walk(walk: &super::framing::Framing, buffer: &[u8], depth: usize, out: &mut Vec<Value>) {
    if depth > super::framing::MAX_BUNDLE_DEPTH {
        return;
    }
    for frame in &walk.frames {
        match frame.kind {
            super::framing::FrameKind::Packet => out.push(classify(frame.bytes(buffer))),
            super::framing::FrameKind::Bundle => {
                if let Some(data) = super::framing::decompress_bundle(frame.payload(buffer)) {
                    expand(&data, depth + 1, out);
                } else {
                    out.push(json!({ "kind": "bundle", "hex": hex(frame.bytes(buffer)) }));
                }
            }
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(out, "{byte:02X}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_bytes(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn a_known_frame_becomes_its_fields() {
        // A target record: target 2839, its target 0.
        let view = classify(&hex_bytes("0A353897160000"));
        assert_eq!(view["kind"], "known");
        assert_eq!(view["opcode"], "35 38");
        assert_eq!(view["category"], "target");
        assert_eq!(view["fields"]["target"], 2839);
        assert_eq!(view["fields"]["targetOf"], 0);
    }

    #[test]
    fn an_unknown_frame_keeps_every_byte() {
        let packet = hex_bytes("0701020304050607");
        let view = classify(&packet);
        assert_eq!(view["kind"], "unknown");
        assert_eq!(view["hex"], "0701020304050607");
        assert!(view.get("fields").is_none());
    }

    #[test]
    fn frames_inside_an_lz4_bundle_are_expanded_and_classified() {
        fn varint(mut v: u32) -> Vec<u8> {
            let mut out = Vec::new();
            loop {
                let b = (v & 0x7F) as u8;
                v >>= 7;
                if v == 0 { out.push(b); return out; }
                out.push(b | 0x80);
            }
        }
        let framed = hex_bytes("0A353897160000");
        let mut bundle = vec![0xFF, 0xFF];
        bundle.extend_from_slice(&(framed.len() as u32).to_le_bytes());
        bundle.extend_from_slice(&lz4_flex::compress(&framed));
        let mut packet = varint(bundle.len() as u32 + 4);
        packet.extend_from_slice(&bundle);

        let (consumed, frames) = classify_frames(&packet);
        assert_eq!(consumed, packet.len());
        assert_eq!(frames.len(), 1, "{frames:?}");
        assert_eq!(frames[0]["category"], "target");
        assert_eq!(frames[0]["fields"]["target"], 2839);
    }

    #[test]
    fn a_known_category_without_a_reader_still_gets_a_category() {
        // A damage frame: the meter knows what it is; the fight parser needs
        // its state and is not run for this view.
        let view = classify(&hex_bytes("0604380102030405"));
        assert_eq!(view["kind"], "known");
        assert_eq!(view["category"], "damage");
        assert!(view.get("fields").is_none());
        assert_eq!(view["hex"], "0604380102030405");
    }
}
