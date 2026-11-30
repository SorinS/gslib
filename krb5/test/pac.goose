// krb5.pac against go-krb5: every PAC vector of test/vectors/pac.txt read
// and printed in the form tools/krb5oracle prints go-krb5's reading in;
// the two must agree line for line (test/vectors/pac_oracle.txt). Then the
// server signature of go-krb5's test PAC checked with sysHTTP's key (and
// refused when anything changes), the KDC signature checked with a wrong
// key refused, extended UPN_DNS_INFO and PAC_REQUESTOR made here,
// malformed PACs, a PAC whose server signature is unkeyed (refused), and a
// ticket with two PACs (refused).

import std;
import os;
import gslib from "../..";
import crypto from "SorinS/goose-crypto@v0.9.5";
import gslib.krb5;
import gslib.krb5.krb5_crypto;
import gslib.krb5.messages;
import gslib.krb5.keytab;
import gslib.krb5.ndr;
import gslib.krb5.pac;
import gslib.krb5.claims;
import gslib.krb5.ccache;
import gslib.krb5.service;
import tv;

fn groups(out: u8[>..]&, g: const krb5::GroupMembership[:]) {
    var first = true;
    for x in g {
        if !first { out.push(','); }
        format_int(out, x.rid, 10, 0, ' ');
        out.push(':');
        format_int(out, x.attributes, 10, 0, ' ');
        first = false;
    }
}

fn sid_attrs(out: u8[>..]&, s: const krb5::SidAttr[:]) {
    var first = true;
    for x in s {
        if !first { out.push(','); }
        out.append(x.sid);
        out.push(':');
        format_int(out, x.attributes, 10, 0, ' ');
        first = false;
    }
}

fn dump_logon(out: u8[>..]&, b: const u8[:]) {
    let k, err = krb5::decode_logon_info(b);
    if err != krb5::OK { out.append("kvi.error\n"); return; }
    out.append(str("kvi.times=", k.logon_time, ",", k.logoff_time, ",", k.kickoff_time, ",", k.password_last_set, ",",
                   k.password_can_change, ",", k.password_must_change, "\n"));
    out.append(str("kvi.names=", k.effective_name, "|", k.full_name, "|", k.logon_script, "|", k.profile_path, "|",
                   k.home_directory, "|", k.home_directory_drive, "\n"));
    out.append(str("kvi.counts=", k.logon_count, ",", k.bad_password_count, "\n"));
    out.append(str("kvi.ids=", k.user_id, ",", k.primary_group_id, "\n"));
    out.append("kvi.groups=");
    groups(out, k.group_ids);
    out.push('\n');
    out.append(str("kvi.user_flags=", k.user_flags, "\n"));
    out.append(str("kvi.session_key=", tv::to_hex(k.user_session_key), "\n"));
    out.append(str("kvi.server=", k.logon_server, "|", k.logon_domain_name, "\n"));
    out.append(str("kvi.domain_id=", k.logon_domain_id, "\n"));
    out.append(str("kvi.uac=", k.user_account_control, ",", k.sub_auth_status, "\n"));
    out.append(str("kvi.ilogon=", k.last_successful_ilogon, ",", k.last_failed_ilogon, ",", k.failed_ilogon_count, "\n"));
    out.append("kvi.extra_sids=");
    sid_attrs(out, k.extra_sids);
    out.push('\n');
    out.append(str("kvi.resource=", k.resource_group_domain_sid, "|"));
    groups(out, k.resource_group_ids);
    out.push('\n');
}

fn dump_sig(out: u8[>..]&, name: const u8[:], b: const u8[:]) {
    let s, err = krb5::decode_signature(b);
    if err != krb5::OK { out.append(str(name, ".error\n")); return; }
    out.append(str(name, "=", s.sig_type, "|", tv::to_hex(s.signature), "|", s.rodc_id, "\n"));
}

fn dump_pac(out: u8[>..]&, b: const u8[:]) {
    let bufs, err = krb5::pac_buffers(b);
    if err != krb5::OK { out.append("pac.error\n"); return; }
    out.append(str("pac.buffers=", bufs.len, "\n"));
    for x in bufs {
        out.append(str("buffer=", x.ul_type, ",", x.size, ",", x.offset, "\n"));
        let off = x.offset as! i64;
        let end = off + x.size;
        let d = b[off..end];
        if x.ul_type == 1 { dump_logon(out, d); }
        if x.ul_type == 6 { dump_sig(out, "server_sig", d); }
        if x.ul_type == 7 { dump_sig(out, "kdc_sig", d); }
        if x.ul_type == 10 {
            let c, cerr = krb5::decode_client_info(d);
            out.append(if cerr != krb5::OK { str("client_info.error\n") } else { str("client_info=", c.client_id, "|", c.name, "\n") });
        }
        if x.ul_type == 11 {
            let s, serr = krb5::decode_delegation_info(d);
            if serr != krb5::OK { out.append("s4u.error\n"); }
            else {
                out.append(str("s4u=", s.proxy_target, "|"));
                var first = true;
                for t in s.transited { if !first { out.push(','); } out.append(t); first = false; }
                out.push('\n');
            }
        }
        if x.ul_type == 12 {
            let u, uerr = krb5::decode_upn_dns_info(d);
            out.append(if uerr != krb5::OK { str("upn.error\n") } else { str("upn=", u.upn, "|", u.dns_domain, "|", u.flags, "\n") });
        }
    }
}

fn dump_claims(out: u8[>..]&, b: const u8[:]) {
    let arrays, err = krb5::decode_claims(b);
    if err != krb5::OK { out.append("claims.error\n"); return; }
    for a in arrays {
        var n = 0;
        for c in a.claims { n++; }
        out.append(str("claims.array=", a.source_type, ",", n, "\n"));
        for c in a.claims {
            out.append(str("claim=", c.id, "|", c.claim_type, "|"));
            var first = true;
            if c.claim_type == krb5::CLAIM_TYPE_STRING {
                for v in c.strings { if !first { out.push(','); } out.append(v); first = false; }
            } else {
                for v in c.ints {
                    if !first { out.push(','); }
                    if c.claim_type == krb5::CLAIM_TYPE_INT64 { format_int(out, v as! i64, 10, 0, ' '); }
                    else { format_uint(out, v, 10, 0, ' '); }
                    first = false;
                }
            }
            out.push('\n');
        }
    }
}

fn dump(name: const u8[:], b: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    out.append(str("== ", name, "\n"));
    if name.starts_with("MarshaledPAC_AuthorizationData") {
        let ad, err = krb5::decode_authdata(b);
        if err != krb5::OK { out.append("ad.error\n"); return out; }
        let p, ok = krb5::pac_from_authz(ad);
        if ok { dump_pac(out, p); }
    } else if name == "MarshaledPAC_AD_WIN2K_PAC" {
        dump_pac(out, b);
    } else if name.starts_with("MarshaledPAC_Kerb_Validation_Info") {
        dump_logon(out, b);
    } else if name == "MarshaledPAC_Client_Info" {
        let c, err = krb5::decode_client_info(b);
        out.append(str("client_info=", c.client_id, "|", c.name, "\n"));
    } else if name == "MarshaledPAC_UPN_DNS_Info" {
        let u, err = krb5::decode_upn_dns_info(b);
        out.append(str("upn=", u.upn, "|", u.dns_domain, "|", u.flags, "\n"));
    } else if name == "MarshaledPAC_Server_Signature" {
        dump_sig(out, "server_sig", b);
    } else if name == "MarshaledPAC_KDC_Signature" {
        dump_sig(out, "kdc_sig", b);
    } else if name.starts_with("MarshaledPAC_ClientClaimsInfo") && !name.ends_with("XPRESS_HUFF") {
        dump_claims(out, b);
    }
    return out;
}

fn against_oracle() {
    var ours: u8[>..] = [];
    tv::each_row("vectors/pac.txt") { r: tv::Row& =>
        let name = r.next();
        ours.append(dump(name, tv::hex(r.next())));
    };
    var theirs: u8[>..] = [];
    tv::check("read pac_oracle.txt", read_file("vectors/pac_oracle.txt", theirs));
    // Line by line, the oracle's comment line skipped.
    var t_lines: u8[][>..] = [];
    var s = 0;
    for i in theirs.len { if theirs[i] == '\n' { if theirs[s] != '#' { t_lines.push(theirs[s..i]); } s = i + 1; } }
    var o_lines: u8[][>..] = [];
    s = 0;
    for i in ours.len { if ours[i] == '\n' { o_lines.push(ours[s..i]); s = i + 1; } }
    var n = 0;
    for t in t_lines {
        var k = 0;
        var o: u8[>..] = [];
        for x in o_lines { if k == n { o.append(x); } k++; }
        tv::check_eq(str("oracle line ", n + 1), o, t);
        n++;
    }
    var m = 0;
    for x in o_lines { m++; }
    tv::check_int("oracle lines", m, n);
}

fn signatures() {
    var pac_hex: u8[>..] = [];
    var kt_hex: u8[>..] = [];
    tv::each_row("vectors/pac.txt") { r: tv::Row& =>
        let name = r.next();
        if name == "MarshaledPAC_AD_WIN2K_PAC" { pac_hex.append(r.next()); }
    };
    tv::each_row("vectors/files.txt") { r: tv::Row& =>
        let name = r.next();
        if name == "KEYTAB_SYSHTTP_TEST_GOKRB5" { kt_hex.append(r.next()); }
    };
    let b = tv::hex(pac_hex);
    let kt, kerr = krb5::keytab_parse(tv::hex(kt_hex));
    let key, kv, err = krb5::keytab_key(kt, "sysHTTP", "TEST.GOKRB5", 18, 2);
    tv::check_int("sysHTTP key", err, krb5::OK);
    let p, perr = krb5::decode_pac(b);
    tv::check_int("decode pac", perr, krb5::OK);
    tv::check("pac parts", p.has_logon_info && p.has_client_info && p.has_upn_dns_info && p.has_server_sig && p.has_kdc_sig);
    tv::check_int("server signature", krb5::pac_verify_server(b, p, key), krb5::OK);
    tv::check_eq("upn", p.upn_dns_info.upn, "testuser1@test.gokrb5");
    // The SIDs of the user, as a token would have them.
    let sids = krb5::logon_sids(p.logon_info);
    var first: u8[>..] = [];
    var n = 0;
    for s in sids { if n == 0 { first.append(s); } n++; }
    tv::check_eq("user sid", first, "S-1-5-21-3167651404-3865080224-2280184895-1105");
    tv::check_int("sids", n, 2 + 4 + 2);
    // Any changed byte breaks the server signature (outside the signatures).
    var changed = 0;
    for at in [100, 300, 650, 700] {
        var c: u8[>..] = [];
        c.append(b);
        c[at] = c[at] ^ 1;
        let q, qerr = krb5::decode_pac(c);
        if qerr == krb5::OK {
            tv::check_int(str("tampered at ", at), krb5::pac_verify_server(c, q, key), krb5::ERR_PAC_SIGNATURE);
            changed++;
        }
    }
    tv::check("tampering checked", changed >= 3);
    tv::check_int("wrong key", krb5::pac_verify_server(b, p, krb5::random_key(18)), krb5::ERR_PAC_SIGNATURE);
    tv::check_int("kdc signature with a wrong key", krb5::pac_verify_kdc(p, krb5::random_key(23)), krb5::ERR_PAC_SIGNATURE);
}

fn le16(out: u8[>..]&, v: i64) { out.push(v as! u8); out.push((v >> 8) as! u8); }
fn le32(out: u8[>..]&, v: i64) { le16(out, v & 0xffff); le16(out, v >> 16); }

fn utf16(out: u8[>..]&, s: const u8[:]) { for c in s { out.push(c); out.push(0); } }

fn upn_extended() {
    // UPN_DNS_INFO with the S flag: UPN, DNS domain, SAM name, SID.
    var sid: u8[>..] = [1, 4, 0, 0, 0, 0, 0, 5];
    for v in [21, 1, 2, 1105] { le32(sid, v); }
    var b: u8[>..] = [];
    let upn = "u@x.test";
    let dns = "X.TEST";
    let sam = "u";
    let base = 20;
    le16(b, upn.len * 2); le16(b, base);
    le16(b, dns.len * 2); le16(b, base + upn.len * 2);
    le32(b, 3);
    le16(b, sam.len * 2); le16(b, base + (upn.len + dns.len) * 2);
    le16(b, sid.len); le16(b, base + (upn.len + dns.len + sam.len) * 2);
    utf16(b, upn);
    utf16(b, dns);
    utf16(b, sam);
    b.append(sid);
    let u, err = krb5::decode_upn_dns_info(b);
    tv::check("extended upn", err == krb5::OK && u.has_sam && u.upn == upn && u.dns_domain == dns && u.sam_name == sam &&
              u.sid == "S-1-5-21-1-2-1105");
    let s2, ok = krb5::sid_from_bytes(sid[..10]);
    tv::check("short sid refused", !ok);
    let big: u8[8] = [1, 0, 1, 2, 3, 4, 5, 6];
    let s3, ok3 = krb5::sid_from_bytes(big);
    tv::check_eq("large authority", s3, "S-1-0x010203040506");
}

fn malformed() {
    tv::each_row("vectors/pac.txt") { r: tv::Row& =>
        let name = r.next();
        let b = tv::hex(r.next());
        if name == "MarshaledPAC_AD_WIN2K_PAC" {
            for n in [0, 7, 8, 30, 100, 500, b.len - 5] {
                let p, err = krb5::decode_pac(b[..n]);
                tv::check(str("truncated pac ", n), err != krb5::OK);
            }
        }
        if name.starts_with("MarshaledPAC_Kerb_Validation_Info") {
            for n in [0, 15, 16, 40, 200, b.len / 2, b.len - 4] {
                let k, err = krb5::decode_logon_info(b[..n]);
                tv::check(str("truncated logon info ", n), err != krb5::OK);
            }
        }
    };
}

// The one compressed vector go-krb5 has (and reads wrongly, with HPACK's
// Huffman code): the metadata's uncompressed size must come out exactly,
// and decode as a ClaimsSet.
fn compressed_claims() {
    var b: u8[>..] = [];
    tv::each_row("vectors/pac.txt") { r: tv::Row& =>
        let name = r.next();
        if name.ends_with("XPRESS_HUFF") { b.append(tv::hex(r.next())); }
    };
    tv::check("xpress vector", b.len > 0);
    let arrays, err = krb5::decode_claims(b);
    tv::check_int("xpress claims decode", err, krb5::OK);
    var n = 0;
    var ids: u8[>..] = [];
    for a in arrays {
        for c in a.claims {
            n++;
            tv::check(str("claim id ", c.id), c.id.starts_with("ad://ext/"));
            ids.append(c.id);
            ids.push(' ');
        }
    }
    // What the uncompressed vectors hold for the same user: objectClass as
    // in ClientClaimsInfoMultiUint, sAMAccountName as in ClientClaimsInfoStr,
    // and sAMAccountType SAM_USER_OBJECT (0x30000000).
    tv::check_eq("xpress claim ids", ids,
                 "ad://ext/objectClass:88d5de791e7b27e6 ad://ext/sAMAccountName:88d5d9085ea5c0c0 ad://ext/sAMAccountType:88d5de79a7ecf8c7 ");
    for a in arrays {
        for c in a.claims {
            if c.id.starts_with("ad://ext/objectClass") {
                let want: u64[4] = [655369, 65543, 65542, 65536];
                tv::check("objectClass values", c.claim_type == 2 && c.ints == want);
            }
            if c.id.starts_with("ad://ext/sAMAccountName") {
                var v: u8[>..] = [];
                for x in c.strings { v.append(x); }
                tv::check_eq("sAMAccountName", v, "testuser1");
            }
            if c.id.starts_with("ad://ext/sAMAccountType") {
                let want: u64[1] = [0x30000000];
                tv::check("sAMAccountType", c.claim_type == 1 && c.ints == want);
            }
        }
    }
    // Cut short, the compressed data runs out before the declared size.
    let cut, cerr = krb5::decode_claims(b[..b.len - 40]);
    tv::check("truncated xpress refused", cerr != krb5::OK);
}

let NOW = 1800000000;

fn le64(out: u8[>..]&, v: u64) { for i in 8 { out.push((v >> ((8 * i) as! u64)) as! u8); } }

// A PAC of CLIENT_INFO (alice at NOW) and a server signature of sig_type
// made with `key` (ignored by the unkeyed types, which anyone can make).
fn signed_pac(key: krb5::Key, sig_type: i32) -> u8[>..] {
    let n = krb5::cksum_len(sig_type);
    var p: u8[>..] = [];
    le32(p, 2); le32(p, 0);
    le32(p, 10); le32(p, 20); le64(p, 40);
    le32(p, 6); le32(p, 4 + n); le64(p, 64);
    le64(p, krb5::unix_to_filetime(NOW));
    le16(p, 10);
    utf16(p, "alice");
    while p.len < 64 { p.push(0); }
    le32(p, sig_type);
    for i in n { p.push(0); }
    var sum: u8[>..] = [];
    tv::check_int(str("sign with ", sig_type), krb5::checksum(key, sig_type, krb5::USAGE_KERB_NON_KERB_CKSUM_SALT, p, sum),
                  krb5::OK);
    for i in n { p[68 + i] = sum[i]; }
    return p;
}

fn context_with(authz: const krb5::AuthData[:], svc: krb5::Key) -> krb5::ApContext {
    return krb5::ApContext {
        client: "alice", client_realm: "EXAMPLE.COM", client_type: 1, server: "HTTP/web.example", server_realm: "EXAMPLE.COM",
        session_key: krb5::no_key(), has_subkey: false, subkey: krb5::no_key(), has_seq_number: false, seq_number: 0,
        ap_options: 0, ticket_flags: 0, authtime: NOW, endtime: NOW + 3600, ctime: NOW, cusec: 0, has_cksum: false,
        cksum: krb5::no_checksum(), authz: authz, kvno: 3, service_key: svc,
    };
}

fn forged() {
    let svc = krb5::random_key(18);
    // Signed with the service's key: taken.
    let good = signed_pac(svc, krb5::CKSUM_HMAC_SHA1_96_AES256);
    let one: krb5::AuthData[] = [krb5::AuthData { ad_type: krb5::AD_WIN2K_PAC, data: copy(good) }];
    let c_one = context_with(one, svc);
    let p, found, err = krb5::pac_verify(c_one, svc);
    tv::check("keyed server signature", found && err == krb5::OK);
    // An unkeyed checksum in place of the signature: anyone's forgery.
    for t in [krb5::CKSUM_RSA_MD5, krb5::CKSUM_SHA1] {
        let bad = signed_pac(svc, t);
        let ad: krb5::AuthData[] = [krb5::AuthData { ad_type: krb5::AD_WIN2K_PAC, data: copy(bad) }];
        let c_ad = context_with(ad, svc);
    let q, qf, qerr = krb5::pac_verify(c_ad, svc);
        tv::check_int(str("unkeyed server signature ", t), qerr, krb5::ERR_PAC_SIGNATURE);
    }
    // Two PACs, both good: which one counts is ambiguous, so neither.
    let two: krb5::AuthData[] = [krb5::AuthData { ad_type: krb5::AD_WIN2K_PAC, data: copy(good) },
                                 krb5::AuthData { ad_type: krb5::AD_WIN2K_PAC, data: copy(good) }];
    let c_two = context_with(two, svc);
    let p2, f2, e2 = krb5::pac_verify(c_two, svc);
    tv::check_int("two PACs", e2, krb5::ERR_PAC);
    var inner: u8[>..] = [];
    krb5::encode_authdata(inner, one);
    let nested: krb5::AuthData[] = [krb5::AuthData { ad_type: krb5::AD_WIN2K_PAC, data: copy(good) },
                                    krb5::AuthData { ad_type: krb5::AD_IF_RELEVANT, data: copy(inner) }];
    let c_nested = context_with(nested, svc);
    let p3, f3, e3 = krb5::pac_verify(c_nested, svc);
    tv::check_int("a second PAC inside AD-IF-RELEVANT", e3, krb5::ERR_PAC);
}

// FILETIMEs to Unix seconds at the ends of u64, past 2^63 too.
fn filetimes() {
    tv::check_int("filetime 0", krb5::filetime_to_unix(0), -11644473600);
    tv::check_int("filetime 1970", krb5::filetime_to_unix(116444736000000000), 0);
    tv::check_int("filetime 2^63", krb5::filetime_to_unix(0x8000000000000000), 910692730085);
    tv::check_int("filetime max", krb5::filetime_to_unix(0xFFFFFFFFFFFFFFFF), 1833029933770);
    tv::check_int("filetime round trip", krb5::filetime_to_unix(krb5::unix_to_filetime(1700000000)), 1700000000);
}

fn main() {
    filetimes();
    against_oracle();
    compressed_claims();
    signatures();
    upn_extended();
    malformed();
    forged();
    tv::done("pac");
}
