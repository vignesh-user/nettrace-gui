//! Microsoft-Windows-DNS-Client, event 3008: a lookup finished, with its
//! status and results.
//!
//! 3008 is logged inside the process that asked, so the event header names
//! the requester. It covers failures and answers from the cache.

use ferrisetw::parser::Parser;
use ferrisetw::provider::Provider;
use ferrisetw::EventRecord;
use std::net::IpAddr;

use super::{provider, time, Event, Sender};
use crate::types::DnsAnswer;

pub fn make(out: Sender) -> Provider {
    provider("1c95126e-7eea-49a9-a3fe-a378b03ddb4d", 0, &[3008], out, parse)
}

fn parse(record: &EventRecord, p: &Parser) -> Option<Event> {
    Some(Event::Dns {
        pid: record.process_id(),
        time: time(record),
        query: p.try_parse("QueryName").ok()?,
        record_type: p.try_parse("QueryType").ok()?,
        status: p.try_parse("QueryStatus").ok()?,
        results: p.try_parse("QueryResults").unwrap_or_default(),
    })
}

/// ERROR_INVALID_PARAMETER: the call was refused and no lookup took place.
/// `getaddrinfo` causes one of these just before every real lookup, so
/// showing them would report a failure for each success.
pub const REJECTED: u32 = 87;

pub fn type_name(t: u32) -> String {
    match t {
        1 => "A", 2 => "NS", 5 => "CNAME", 6 => "SOA", 12 => "PTR", 15 => "MX", 16 => "TXT",
        28 => "AAAA", 33 => "SRV", 64 => "SVCB", 65 => "HTTPS", 255 => "ANY",
        n => return n.to_string(),
    }.to_string()
}

/// `QueryResults` is a list separated by `;`. Addresses stand alone, IPv4
/// often as `::ffff:1.2.3.4`. Other records look like `type:  5 name`.
pub fn parse_results(s: &str) -> Vec<DnsAnswer> {
    s.split(';').map(str::trim).filter(|s| !s.is_empty()).map(|item| {
        if let Ok(ip) = item.parse::<IpAddr>() {
            let ip = ip.to_canonical();
            let t = if ip.is_ipv4() { "A" } else { "AAAA" };
            return DnsAnswer { record_type: Some(t.into()), value: ip.to_string() };
        }
        let typed = item.strip_prefix("type:").map(str::trim_start).and_then(|rest| {
            let (number, value) = rest.split_once(' ').unwrap_or((rest, ""));
            Some((type_name(number.parse().ok()?), value.trim().to_string()))
        });
        match typed {
            Some((t, value)) => DnsAnswer { record_type: Some(t), value },
            None => DnsAnswer { record_type: None, value: item.to_string() },
        }
    }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cname_mapped_and_plain_addresses() {
        let r = parse_results("type:  5 www.example.net;::ffff:93.184.216.34;2001:db8::1;1.2.3.4;");
        let got: Vec<_> = r.iter()
            .map(|a| (a.record_type.as_deref().unwrap(), a.value.as_str())).collect();
        assert_eq!(got, [("CNAME", "www.example.net"), ("A", "93.184.216.34"),
            ("AAAA", "2001:db8::1"), ("A", "1.2.3.4")]);
    }

    #[test]
    fn odd_input_is_kept_as_text() {
        assert!(parse_results("").is_empty() && parse_results(" ; ;").is_empty());
        for s in ["type:", "type: x y", "héllo", "type:99999999999 a"] {
            assert_eq!(parse_results(s), [DnsAnswer { record_type: None, value: s.into() }]);
        }
    }
}
