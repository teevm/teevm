use std::collections::BTreeSet;

pub const MAX_ORIGINS: usize = 100;
pub const PATH: &str = "/.well-known/ii-alternative-origins";

pub fn parse(origins: Vec<String>) -> Result<Vec<String>, &'static str> {
    if origins.len() > MAX_ORIGINS {
        return Err("alternative origins");
    }
    let mut seen = BTreeSet::new();
    for origin in &origins {
        if !is_https_origin(origin) || !seen.insert(origin.as_str()) {
            return Err("alternative origins");
        }
    }
    Ok(origins)
}

pub fn body(origins: &[String]) -> Vec<u8> {
    let mut out = b"{\"alternativeOrigins\":[".to_vec();
    for (index, origin) in origins.iter().enumerate() {
        if index > 0 {
            out.push(b',');
        }
        out.push(b'"');
        out.extend(origin.as_bytes());
        out.push(b'"');
    }
    out.extend(b"]}");
    out
}

fn is_https_origin(origin: &str) -> bool {
    let Some(rest) = origin.strip_prefix("https://") else {
        return false;
    };
    if rest.is_empty()
        || rest.len() > 200
        || rest.bytes().any(|byte| {
            !byte.is_ascii_graphic() || matches!(byte, b'/' | b'?' | b'#' | b'@' | b'"' | b'\\' | b' ' | b'[' | b']')
        })
    {
        return false;
    }
    let (host, port) = match rest.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit()) => (host, Some(port)),
        Some(_) => return false,
        None => (rest, None),
    };
    if host.is_empty() || host.starts_with('.') || host.ends_with('.') || host.contains(':') {
        return false;
    }
    if !host.bytes().any(|byte| byte.is_ascii_alphanumeric()) {
        return false;
    }
    match port {
        None => true,
        Some(port) => matches!(port.parse::<u16>(), Ok(port) if port > 0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origins_are_stored_exactly_and_bounded() {
        let origins = parse(vec![
            "https://app.example".to_string(),
            "https://www.example:8443".to_string(),
        ])
        .unwrap();
        assert_eq!(
            body(&origins),
            br#"{"alternativeOrigins":["https://app.example","https://www.example:8443"]}"#
        );
        assert_eq!(body(&[]), br#"{"alternativeOrigins":[]}"#);
        assert!(parse(vec!["https://app.example/".to_string()]).is_err());
        assert!(parse(vec!["http://app.example".to_string()]).is_err());
        assert!(parse(vec!["https://:443".to_string()]).is_err());
        assert!(parse(vec!["https://app.example:99999".to_string()]).is_err());
        assert!(parse(vec!["https://app.example:0".to_string()]).is_err());
        assert!(
            parse(vec![
                "https://app.example".to_string(),
                "https://app.example".to_string()
            ])
            .is_err()
        );
        let many: Vec<_> = (0..MAX_ORIGINS)
            .map(|index| format!("https://a{index}.example"))
            .collect();
        assert_eq!(parse(many).unwrap().len(), MAX_ORIGINS);
        let too_many: Vec<_> = (0..=MAX_ORIGINS)
            .map(|index| format!("https://b{index}.example"))
            .collect();
        assert!(parse(too_many).is_err());
    }
}
