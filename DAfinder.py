#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from ldap3 import Server, Connection, ALL, NTLM, Tls, SUBTREE
import ssl
import argparse
import sys
import json
from typing import List, Dict, Any


def sid_bytes_to_str(sid_bytes: bytes) -> str:
    """
    Convert binary SID (objectSid) to string SID format: S-1-5-21-...
    """
    if not sid_bytes or len(sid_bytes) < 8:
        raise ValueError("Incorrect SID")

    revision = sid_bytes[0]
    sub_auth_count = sid_bytes[1]
    identifier_authority = int.from_bytes(sid_bytes[2:8], byteorder='big')

    expected_len = 8 + (sub_auth_count * 4)
    if len(sid_bytes) < expected_len:
        raise ValueError(
            f"Incorrect SID: expected  {expected_len} bytes, gets {len(sid_bytes)}."
        )

    sub_auths = []
    offset = 8
    for _ in range(sub_auth_count):
        sub_auth = int.from_bytes(sid_bytes[offset:offset + 4], byteorder='little')
        sub_auths.append(str(sub_auth))
        offset += 4

    return f"S-{revision}-{identifier_authority}" + (f"-{'-'.join(sub_auths)}" if sub_auths else "")


def get_entry_sid(entry) -> str:
    """
    Safely extract and decode objectSid from LDAP entry.
    """
    if "objectSid" not in entry:
        return ""
    raw_vals = entry["objectSid"].raw_values
    if not raw_vals:
        return ""
    return sid_bytes_to_str(raw_vals[0])


def parse_args():
    parser = argparse.ArgumentParser(
        description="Getting SID Administrator and all members of Domain Admins group via LDAP."
    )
    parser.add_argument("--dc", required=True, help="FQDN/IP DC (example dc01.corp.local)")
    parser.add_argument("--domain", required=True, help="Domain realm (example CORP)")
    parser.add_argument("--user", required=True, help="User")
    parser.add_argument("--password", required=True, help="Password")
    parser.add_argument("--base-dn", required=True, help="Base DN (example DC=corp,DC=local")
    parser.add_argument("--use-ldaps", action="store_true", help="Use LDAPS")
    parser.add_argument("--insecure", action="store_true", help="Disable TLS cert check")
    parser.add_argument("--json-out", default="", help="Path to json output")
    return parser.parse_args()


def build_connection(dc: str, use_ldaps: bool, insecure: bool, domain: str, user: str, password: str) -> Connection:
    tls = None
    if use_ldaps:
        if insecure:
            tls = Tls(validate=ssl.CERT_NONE, version=ssl.PROTOCOL_TLSv1_2)
        else:
            tls = Tls(validate=ssl.CERT_REQUIRED, version=ssl.PROTOCOL_TLSv1_2)

    server = Server(dc, use_ssl=use_ldaps, get_info=ALL, tls=tls)
    bind_user = f"{domain}\\{user}"

    conn = Connection(
        server,
        user=bind_user,
        password=password,
        authentication=NTLM,
        auto_bind=True
    )
    return conn


def get_administrator_info(conn: Connection, base_dn: str) -> Dict[str, Any]:
    """
    Keep original functionality: find Administrator and return SID.
    """
    search_filter = "(&(objectClass=user)(sAMAccountName=Administrator))"
    attributes = ["distinguishedName", "objectSid", "sAMAccountName"]

    ok = conn.search(
        search_base=base_dn,
        search_filter=search_filter,
        search_scope=SUBTREE,
        attributes=attributes,
        size_limit=2
    )

    if not ok or len(conn.entries) == 0:
        raise RuntimeError("User Administrator not found in Base DN.")

    if len(conn.entries) > 1:
        dns = [e.entry_dn for e in conn.entries]
        raise RuntimeError(f"Several administrators were found: {dns}")

    entry = conn.entries[0]
    sid = get_entry_sid(entry)

    return {
        "sAMAccountName": entry["sAMAccountName"].value if "sAMAccountName" in entry else "",
        "dn": entry.entry_dn,
        "sid": sid
    }


def find_domain_admins_group_dn(conn: Connection, base_dn: str) -> str:
    attributes = ["distinguishedName", "cn", "sAMAccountName", "objectSid", "primaryGroupToken"]

    filter_1 = "(&(objectCategory=group)(sAMAccountName=Domain Admins))"
    ok = conn.search(
        search_base=base_dn,
        search_filter=filter_1,
        search_scope=SUBTREE,
        attributes=attributes,
        size_limit=10
    )
    if ok and len(conn.entries) >= 1:
        if len(conn.entries) > 1:
            for e in conn.entries:
                cn = (e["cn"].value or "") if "cn" in e else ""
                if cn.lower() == "domain admins":
                    return e.entry_dn
        return conn.entries[0].entry_dn

    filter_2 = "(&(objectCategory=group)(cn=Domain Admins))"
    ok = conn.search(
        search_base=base_dn,
        search_filter=filter_2,
        search_scope=SUBTREE,
        attributes=attributes,
        size_limit=10
    )
    if ok and len(conn.entries) >= 1:
        return conn.entries[0].entry_dn

    filter_3 = "(&(objectCategory=group)(primaryGroupToken=512))"
    ok = conn.search(
        search_base=base_dn,
        search_filter=filter_3,
        search_scope=SUBTREE,
        attributes=attributes,
        size_limit=20
    )
    if ok and len(conn.entries) >= 1:
        if len(conn.entries) == 1:
            return conn.entries[0].entry_dn

        for e in conn.entries:
            sam = (e["sAMAccountName"].value or "") if "sAMAccountName" in e else ""
            cn = (e["cn"].value or "") if "cn" in e else ""
            if sam.lower() == "domain admins" or cn.lower() == "domain admins":
                return e.entry_dn

        print("[!] Several groups were found with primaryGroupToken=512:", file=sys.stderr)
        for e in conn.entries:
            sam = e["sAMAccountName"].value if "sAMAccountName" in e else ""
            print(f"    - {e.entry_dn} (sAMAccountName={sam})", file=sys.stderr)
        return conn.entries[0].entry_dn

    raise RuntimeError(
        "The Domain Admins group not found. Check the base DN, LDAP read permissions, and access to the desired domain/GC."
    )


def get_all_domain_admins_recursive(conn: Connection, base_dn: str, domain_admins_dn: str) -> List[Dict[str, Any]]:
    """
    Get all objects that are members of Domain Admins recursively using OID:
    1.2.840.113556.1.4.1941 (LDAP_MATCHING_RULE_IN_CHAIN)
    """
    search_filter = (
        "(&"
        "(|"
        "(objectClass=user)"
        "(objectClass=group)"
        "(objectClass=msDS-GroupManagedServiceAccount)"
        "(objectClass=msDS-ManagedServiceAccount)"
        ")"
        f"(memberOf:1.2.840.113556.1.4.1941:={domain_admins_dn})"
        ")"
    )
    attributes = ["distinguishedName", "sAMAccountName", "cn", "objectClass", "objectSid", "userPrincipalName"]

    ok = conn.search(
        search_base=base_dn,
        search_filter=search_filter,
        search_scope=SUBTREE,
        attributes=attributes,
        size_limit=0  
    )

    if not ok:
        raise RuntimeError("LDAP-the search for Domain Admins members failed with an error.")

    results = []
    for e in conn.entries:
        # objectClass usually multivalued
        obj_classes = []
        if "objectClass" in e and e["objectClass"].value:
            if isinstance(e["objectClass"].value, list):
                obj_classes = e["objectClass"].value
            else:
                obj_classes = [str(e["objectClass"].value)]

        item = {
            "sAMAccountName": e["sAMAccountName"].value if "sAMAccountName" in e else "",
            "cn": e["cn"].value if "cn" in e else "",
            "userPrincipalName": e["userPrincipalName"].value if "userPrincipalName" in e else "",
            "dn": e.entry_dn,
            "objectClass": obj_classes,
            "sid": get_entry_sid(e),
        }
        results.append(item)

    dedup = {}
    for r in results:
        dedup[r["dn"].lower()] = r

    def sort_key(x):
        classes = [c.lower() for c in x.get("objectClass", [])]
        if "user" in classes:
            rank = 0
        elif "group" in classes:
            rank = 1
        else:
            rank = 2
        name = (x.get("sAMAccountName") or x.get("cn") or x.get("dn") or "").lower()
        return (rank, name)

    return sorted(dedup.values(), key=sort_key)

def print_admin_info(admin_info: Dict[str, Any]):
    print("[+] Administrator")
    print(f"    sAMAccountName: {admin_info.get('sAMAccountName', '')}")
    print(f"    DN: {admin_info.get('dn', '')}")
    print(f"    SID: {admin_info.get('sid', '')}")
    print("")

def print_domain_admins(domain_admins_dn: str, members: List[Dict[str, Any]]):
    print(f"[+] Domain Admins DN: {domain_admins_dn}")
    print(f"[+] Found {len(members)} members")
    print("")

    for idx, m in enumerate(members, 1):
        oc = ",".join(m.get("objectClass", []))
        name = m.get("sAMAccountName") or m.get("cn") or "<no-name>"
        upn = m.get("userPrincipalName") or "-"
        print(f"{idx:03d}. {name}")
        print(f"     UPN: {upn}")
        print(f"     DN : {m.get('dn', '')}")
        print(f"     OC : {oc}")
        print(f"     SID: {m.get('sid', '')}")
        print("")


def main():
    args = parse_args()
    try:
        conn = build_connection(
            dc=args.dc,
            use_ldaps=args.use_ldaps,
            insecure=args.insecure,
            domain=args.domain,
            user=args.user,
            password=args.password
        )
    except Exception as e:
        print(f"[!] Error LDAP binding: {e}", file=sys.stderr)
        sys.exit(1)

    try:
        admin_info = get_administrator_info(conn, args.base_dn)
        print_admin_info(admin_info)

        da_dn = find_domain_admins_group_dn(conn, args.base_dn)
        da_members = get_all_domain_admins_recursive(conn, args.base_dn, da_dn)
        print_domain_admins(da_dn, da_members)

        if args.json_out:
            payload = {
                "administrator": admin_info,
                "domain_admins_group_dn": da_dn,
                "domain_admins_members_recursive": da_members
            }
            with open(args.json_out, "w", encoding="utf-8") as f:
                json.dump(payload, f, ensure_ascii=False, indent=2)
            print(f"[+] JSON saved: {args.json_out}")

    except Exception as e:
        print(f"[!] Error: {e}", file=sys.stderr)
        conn.unbind()
        sys.exit(2)
    conn.unbind()

if __name__ == "__main__":
    main()
