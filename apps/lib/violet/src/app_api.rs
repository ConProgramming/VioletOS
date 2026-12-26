//! App-owned operations over the paired agent or developer Preview channel.
//! The Runtime routes opaque bytes. Each app decides the meaning and effects
//! of its operations and obtains any confirmation it needs.

const MAX_PAYLOAD: usize = 1024;

fn checked(answer: String) -> Result<String, String> {
    match answer.as_str() {
        "ok" => Ok(String::new()),
        _ => answer
            .strip_prefix("ok ")
            .map(str::to_owned)
            .ok_or_else(|| {
                if answer.is_empty() {
                    "unavailable".into()
                } else {
                    answer
                }
            }),
    }
}

pub fn advertise(methods: &[&str]) -> Result<(), String> {
    if methods.is_empty()
        || methods.len() > 16
        || methods.iter().any(|m| {
            m.is_empty()
                || m.len() > 32
                || !m
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        })
    {
        return Err("invalid_methods".into());
    }
    checked(crate::sys(&format!("app-api expose {}", methods.join(" "))))?;
    Ok(())
}

pub fn withdraw() -> Result<(), String> {
    checked(crate::sys("app-api withdraw"))?;
    Ok(())
}

pub struct Request {
    id: u64,
    pub method: String,
    pub payload: Vec<u8>,
}

impl Request {
    /// Reply at most once. A cancelled or expired call refuses the reply.
    pub fn respond(self, payload: &[u8]) -> Result<(), String> {
        let encoded = encode(payload)?;
        checked(crate::sys(&format!("app-api reply {} {encoded}", self.id)))?;
        Ok(())
    }
}

pub fn take() -> Result<Option<Request>, String> {
    let answer = crate::sys("app-api take");
    if answer == "empty" {
        return Ok(None);
    }
    let data = checked(answer)?;
    let mut fields = data.split_whitespace();
    let (Some(id), Some(method), Some(payload), None) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return Err("invalid_response".into());
    };
    Ok(Some(Request {
        id: id.parse().map_err(|_| "invalid_id")?,
        method: method.into(),
        payload: decode(payload)?,
    }))
}

fn encode(payload: &[u8]) -> Result<String, String> {
    use std::fmt::Write;
    if payload.len() > MAX_PAYLOAD {
        return Err("payload_too_large".into());
    }
    if payload.is_empty() {
        return Ok("-".into());
    }
    let mut out = String::with_capacity(payload.len() * 2);
    for byte in payload {
        write!(&mut out, "{byte:02x}").unwrap();
    }
    Ok(out)
}

fn decode(payload: &str) -> Result<Vec<u8>, String> {
    if payload == "-" {
        return Ok(Vec::new());
    }
    if payload.len() > MAX_PAYLOAD * 2
        || payload.len() % 2 != 0
        || !payload.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err("invalid_payload".into());
    }
    (0..payload.len())
        .step_by(2)
        .map(|n| u8::from_str_radix(&payload[n..n + 2], 16).map_err(|_| "invalid_payload".into()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn round_trips_empty_and_binary_payloads() {
        for bytes in [vec![], (0..=255).collect(), vec![255; MAX_PAYLOAD]] {
            assert_eq!(decode(&encode(&bytes).unwrap()).unwrap(), bytes);
        }
        assert!(encode(&vec![0; MAX_PAYLOAD + 1]).is_err());
        assert!(decode("é").is_err());
        assert!(decode("0").is_err());
    }
}
