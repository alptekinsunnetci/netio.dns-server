package zone

import (
	"fmt"
	"net"
	"strings"

	"github.com/miekg/dns"
)

// ParseBIND parses a standard BIND zone file text into a ZoneFile.
func ParseBIND(zoneName string, text string) (*ZoneFile, error) {
	fqdn := MustFQDN(zoneName)
	zp := dns.NewZoneParser(strings.NewReader(text), fqdn, "")

	zf := &ZoneFile{
		Zone:       fqdn,
		TTLDefault: 3600,
		Records:    []RawRecord{},
	}

	// Group records by name+type to build proper Values slices
	type recKey struct{ name, typ string }
	grouped := make(map[recKey]*RawRecord)
	var order []recKey

	getOrCreate := func(name, typ string, ttl uint32) *RawRecord {
		key := recKey{name, typ}
		if rec, exists := grouped[key]; exists {
			return rec
		}
		t := ttl
		rec := &RawRecord{
			Name: name,
			Type: typ,
			TTL:  &t,
		}
		grouped[key] = rec
		order = append(order, key)
		return rec
	}

	for rr, ok := zp.Next(); ok; rr, ok = zp.Next() {
		hdr := rr.Header()
		name := strings.TrimSuffix(hdr.Name, "."+fqdn)
		name = strings.TrimSuffix(name, ".")
		if name == "" || name == fqdn || hdr.Name == fqdn {
			name = "@"
		}

		switch v := rr.(type) {
		case *dns.SOA:
			zf.SOA = SOA{
				MName:       v.Ns,
				RName:       v.Mbox,
				Refresh:     v.Refresh,
				Retry:       v.Retry,
				Expire:      v.Expire,
				NegativeTTL: v.Minttl,
			}
			zf.Serial = v.Serial
			zf.TTLDefault = hdr.Ttl
		case *dns.NS:
			if name == "@" {
				zf.NS = append(zf.NS, v.Ns)
			} else {
				rec := getOrCreate(name, string(TypeNS), hdr.Ttl)
				rec.Values = appendAny(rec.Values, v.Ns)
			}
		case *dns.A:
			rec := getOrCreate(name, string(TypeA), hdr.Ttl)
			rec.Values = appendAny(rec.Values, v.A.String())
		case *dns.AAAA:
			rec := getOrCreate(name, string(TypeAAAA), hdr.Ttl)
			rec.Values = appendAny(rec.Values, v.AAAA.String())
		case *dns.CNAME:
			rec := getOrCreate(name, string(TypeCNAME), hdr.Ttl)
			rec.Value = v.Target
		case *dns.MX:
			rec := getOrCreate(name, string(TypeMX), hdr.Ttl)
			rec.Values = appendAny(rec.Values, map[string]any{
				"preference": float64(v.Preference),
				"host":       v.Mx,
			})
		case *dns.TXT:
			rec := getOrCreate(name, string(TypeTXT), hdr.Ttl)
			rec.Values = appendAny(rec.Values, strings.Join(v.Txt, ""))
		case *dns.SRV:
			rec := getOrCreate(name, string(TypeSRV), hdr.Ttl)
			rec.Values = appendAny(rec.Values, map[string]any{
				"priority": float64(v.Priority),
				"weight":   float64(v.Weight),
				"port":     float64(v.Port),
				"target":   v.Target,
			})
		case *dns.PTR:
			rec := getOrCreate(name, string(TypePTR), hdr.Ttl)
			rec.Values = appendAny(rec.Values, v.Ptr)
		case *dns.CAA:
			rec := getOrCreate(name, string(TypeCAA), hdr.Ttl)
			rec.Values = appendAny(rec.Values, map[string]any{"flags": float64(v.Flag), "tag": v.Tag, "value": v.Value})
		case *dns.DNAME:
			rec := getOrCreate(name, string(TypeDNAME), hdr.Ttl)
			rec.Value = v.Target
		case *dns.NAPTR:
			rec := getOrCreate(name, string(TypeNAPTR), hdr.Ttl)
			rec.Values = appendAny(rec.Values, map[string]any{"order": float64(v.Order), "preference": float64(v.Preference), "flags": v.Flags, "service": v.Service, "regexp": v.Regexp, "replacement": v.Replacement})
		case *dns.SSHFP:
			rec := getOrCreate(name, string(TypeSSHFP), hdr.Ttl)
			rec.Values = appendAny(rec.Values, map[string]any{"algorithm": float64(v.Algorithm), "type": float64(v.Type), "fingerprint": v.FingerPrint})
		case *dns.TLSA:
			rec := getOrCreate(name, string(TypeTLSA), hdr.Ttl)
			rec.Values = appendAny(rec.Values, map[string]any{"usage": float64(v.Usage), "selector": float64(v.Selector), "matching_type": float64(v.MatchingType), "certificate": v.Certificate})
		case *dns.URI:
			rec := getOrCreate(name, string(TypeURI), hdr.Ttl)
			rec.Values = appendAny(rec.Values, map[string]any{"priority": float64(v.Priority), "weight": float64(v.Weight), "target": v.Target})
		case *dns.AFSDB:
			rec := getOrCreate(name, string(TypeAFSDB), hdr.Ttl)
			rec.Values = appendAny(rec.Values, map[string]any{"subtype": float64(v.Subtype), "hostname": v.Hostname})
		case *dns.RP:
			rec := getOrCreate(name, string(TypeRP), hdr.Ttl)
			rec.Values = appendAny(rec.Values, map[string]any{"mbox": v.Mbox, "txt": v.Txt})
		case *dns.HINFO:
			rec := getOrCreate(name, string(TypeHINFO), hdr.Ttl)
			rec.Values = appendAny(rec.Values, map[string]any{"cpu": v.Cpu, "os": v.Os})
		case *dns.LOC:
			rec := getOrCreate(name, string(TypeLOC), hdr.Ttl)
			// Store LOC as the full RDATA string representation
			s := v.String()
			if idx := strings.Index(s, "\tLOC\t"); idx >= 0 {
				rec.Values = appendAny(rec.Values, s[idx+5:])
			}
		case *dns.MINFO:
			rec := getOrCreate(name, string(TypeMINFO), hdr.Ttl)
			rec.Values = appendAny(rec.Values, map[string]any{"rmail": v.Rmail, "email": v.Email})
		case *dns.MB:
			rec := getOrCreate(name, string(TypeMB), hdr.Ttl)
			rec.Values = appendAny(rec.Values, v.Mb)
		case *dns.MG:
			rec := getOrCreate(name, string(TypeMG), hdr.Ttl)
			rec.Values = appendAny(rec.Values, v.Mg)
		case *dns.MR:
			rec := getOrCreate(name, string(TypeMR), hdr.Ttl)
			rec.Values = appendAny(rec.Values, v.Mr)
		case *dns.DNSKEY:
			rec := getOrCreate(name, string(TypeDNSKEY), hdr.Ttl)
			rec.Values = appendAny(rec.Values, map[string]any{"flags": float64(v.Flags), "protocol": float64(v.Protocol), "algorithm": float64(v.Algorithm), "public_key": v.PublicKey})
		case *dns.DS:
			rec := getOrCreate(name, string(TypeDS), hdr.Ttl)
			rec.Values = appendAny(rec.Values, map[string]any{"key_tag": float64(v.KeyTag), "algorithm": float64(v.Algorithm), "digest_type": float64(v.DigestType), "digest": v.Digest})
		case *dns.RRSIG:
			rec := getOrCreate(name, string(TypeRRSIG), hdr.Ttl)
			rec.Values = appendAny(rec.Values, map[string]any{"type_covered": float64(v.TypeCovered), "algorithm": float64(v.Algorithm), "labels": float64(v.Labels), "orig_ttl": float64(v.OrigTtl), "expiration": float64(v.Expiration), "inception": float64(v.Inception), "key_tag": float64(v.KeyTag), "signer_name": v.SignerName, "signature": v.Signature})
		case *dns.NSEC:
			rec := getOrCreate(name, string(TypeNSEC), hdr.Ttl)
			types := make([]any, 0, len(v.TypeBitMap))
			for _, t := range v.TypeBitMap {
				types = append(types, dns.TypeToString[t])
			}
			rec.Values = appendAny(rec.Values, map[string]any{"next_domain": v.NextDomain, "type_bit_map": types})
		case *dns.NSEC3:
			rec := getOrCreate(name, string(TypeNSEC3), hdr.Ttl)
			types := make([]any, 0, len(v.TypeBitMap))
			for _, t := range v.TypeBitMap {
				types = append(types, dns.TypeToString[t])
			}
			rec.Values = appendAny(rec.Values, map[string]any{"hash_algorithm": float64(v.Hash), "flags": float64(v.Flags), "iterations": float64(v.Iterations), "salt": v.Salt, "next_hash": v.NextDomain, "type_bit_map": types})
		}
	}

	if err := zp.Err(); err != nil {
		return nil, fmt.Errorf("parse error: %w", err)
	}

	// Build records in order
	for _, key := range order {
		zf.Records = append(zf.Records, *grouped[key])
	}

	// Defaults if no SOA found
	if zf.SOA.MName == "" {
		zf.SOA = SOA{
			MName:       "ns1." + fqdn,
			RName:       "admin." + fqdn,
			Refresh:     3600,
			Retry:       600,
			Expire:      604800,
			NegativeTTL: 60,
		}
		zf.Serial = 1
	}
	if len(zf.NS) == 0 {
		zf.NS = []string{"ns1." + fqdn}
	}

	return zf, nil
}

// appendAny appends a value to an any-typed slice (building []any).
func appendAny(v any, elem any) []any {
	if v == nil {
		return []any{elem}
	}
	if arr, ok := v.([]any); ok {
		return append(arr, elem)
	}
	return []any{elem}
}

// ExportBIND exports a ZoneFile as standard BIND zone text.
func ExportBIND(zf *ZoneFile) string {
	fqdn := MustFQDN(zf.Zone)
	var sb strings.Builder

	sb.WriteString(fmt.Sprintf("$ORIGIN %s\n", fqdn))
	sb.WriteString(fmt.Sprintf("$TTL %d\n\n", zf.TTLDefault))

	// SOA
	sb.WriteString(fmt.Sprintf("%-24s %d IN SOA %s %s (\n", "@", zf.TTLDefault, zf.SOA.MName, zf.SOA.RName))
	sb.WriteString(fmt.Sprintf("%-40s %d ; serial\n", "", zf.Serial))
	sb.WriteString(fmt.Sprintf("%-40s %d ; refresh\n", "", zf.SOA.Refresh))
	sb.WriteString(fmt.Sprintf("%-40s %d ; retry\n", "", zf.SOA.Retry))
	sb.WriteString(fmt.Sprintf("%-40s %d ; expire\n", "", zf.SOA.Expire))
	sb.WriteString(fmt.Sprintf("%-40s %d ) ; negative TTL\n\n", "", zf.SOA.NegativeTTL))

	// NS records
	for _, ns := range zf.NS {
		sb.WriteString(fmt.Sprintf("%-24s %d IN NS    %s\n", "@", zf.TTLDefault, ns))
	}
	if len(zf.NS) > 0 {
		sb.WriteString("\n")
	}

	// Other records
	for _, rec := range zf.Records {
		name := rec.Name
		if name == "" {
			name = "@"
		}
		ttl := zf.TTLDefault
		if rec.TTL != nil {
			ttl = *rec.TTL
		}
		switch RRType(rec.Type) {
		case TypeA:
			for _, v := range exportStrings(rec.Values) {
				sb.WriteString(fmt.Sprintf("%-24s %d IN A     %s\n", name, ttl, v))
			}
		case TypeAAAA:
			for _, v := range exportStrings(rec.Values) {
				sb.WriteString(fmt.Sprintf("%-24s %d IN AAAA  %s\n", name, ttl, v))
			}
		case TypeCNAME:
			sb.WriteString(fmt.Sprintf("%-24s %d IN CNAME %s\n", name, ttl, rec.Value))
		case TypeMX:
			for _, mx := range exportMXSlice(rec.Values) {
				sb.WriteString(fmt.Sprintf("%-24s %d IN MX    %d %s\n", name, ttl, mx.Preference, mx.Host))
			}
		case TypeTXT:
			for _, v := range exportStrings(rec.Values) {
				sb.WriteString(fmt.Sprintf("%-24s %d IN TXT   \"%s\"\n", name, ttl, v))
			}
		case TypeNS:
			for _, v := range exportStrings(rec.Values) {
				sb.WriteString(fmt.Sprintf("%-24s %d IN NS    %s\n", name, ttl, v))
			}
		case TypeSRV:
			for _, srv := range exportSRVSlice(rec.Values) {
				sb.WriteString(fmt.Sprintf("%-24s %d IN SRV   %d %d %d %s\n", name, ttl, srv.Priority, srv.Weight, srv.Port, srv.Target))
			}
		case TypePTR:
			for _, v := range exportStrings(rec.Values) {
				sb.WriteString(fmt.Sprintf("%-24s %d IN PTR   %s\n", name, ttl, v))
			}
		case TypeCAA:
			for _, c := range exportCAASlice(rec.Values) {
				sb.WriteString(fmt.Sprintf("%-24s %d IN CAA   %d %s \"%s\"\n", name, ttl, c.Flags, c.Tag, c.Value))
			}
		case TypeDNAME:
			sb.WriteString(fmt.Sprintf("%-24s %d IN DNAME %s\n", name, ttl, rec.Value))
		case TypeNAPTR:
			for _, n := range exportNAPTRSlice(rec.Values) {
				sb.WriteString(fmt.Sprintf("%-24s %d IN NAPTR %d %d \"%s\" \"%s\" \"%s\" %s\n", name, ttl, n.Order, n.Preference, n.Flags, n.Service, n.Regexp, n.Replacement))
			}
		case TypeSSHFP:
			for _, s := range exportSSHFPSlice(rec.Values) {
				sb.WriteString(fmt.Sprintf("%-24s %d IN SSHFP %d %d %s\n", name, ttl, s.Algorithm, s.Type, s.Fingerprint))
			}
		case TypeTLSA:
			for _, t := range exportTLSASlice(rec.Values) {
				sb.WriteString(fmt.Sprintf("%-24s %d IN TLSA  %d %d %d %s\n", name, ttl, t.Usage, t.Selector, t.MatchingType, t.Certificate))
			}
		case TypeURI:
			for _, u := range exportURISlice(rec.Values) {
				sb.WriteString(fmt.Sprintf("%-24s %d IN URI   %d %d \"%s\"\n", name, ttl, u.Priority, u.Weight, u.Target))
			}
		case TypeAFSDB:
			for _, a := range exportAFSDBSlice(rec.Values) {
				sb.WriteString(fmt.Sprintf("%-24s %d IN AFSDB %d %s\n", name, ttl, a.Subtype, a.Hostname))
			}
		case TypeRP:
			for _, rp := range exportRPSlice(rec.Values) {
				sb.WriteString(fmt.Sprintf("%-24s %d IN RP    %s %s\n", name, ttl, rp.Mbox, rp.Txt))
			}
		case TypeHINFO:
			for _, h := range exportHINFOSlice(rec.Values) {
				sb.WriteString(fmt.Sprintf("%-24s %d IN HINFO \"%s\" \"%s\"\n", name, ttl, h.CPU, h.OS))
			}
		case TypeLOC:
			for _, l := range exportStrings(rec.Values) {
				sb.WriteString(fmt.Sprintf("%-24s %d IN LOC   %s\n", name, ttl, l))
			}
		case TypeMINFO:
			for _, mi := range exportMINFOSlice(rec.Values) {
				sb.WriteString(fmt.Sprintf("%-24s %d IN MINFO %s %s\n", name, ttl, mi.RMail, mi.Email))
			}
		case TypeMB:
			for _, v := range exportStrings(rec.Values) {
				sb.WriteString(fmt.Sprintf("%-24s %d IN MB    %s\n", name, ttl, v))
			}
		case TypeMG:
			for _, v := range exportStrings(rec.Values) {
				sb.WriteString(fmt.Sprintf("%-24s %d IN MG    %s\n", name, ttl, v))
			}
		case TypeMR:
			for _, v := range exportStrings(rec.Values) {
				sb.WriteString(fmt.Sprintf("%-24s %d IN MR    %s\n", name, ttl, v))
			}
		case TypeDNSKEY:
			for _, dk := range exportDNSKEYSlice(rec.Values) {
				sb.WriteString(fmt.Sprintf("%-24s %d IN DNSKEY %d %d %d %s\n", name, ttl, dk.Flags, dk.Protocol, dk.Algorithm, dk.PublicKey))
			}
		case TypeDS:
			for _, ds := range exportDSSlice(rec.Values) {
				sb.WriteString(fmt.Sprintf("%-24s %d IN DS    %d %d %d %s\n", name, ttl, ds.KeyTag, ds.Algorithm, ds.DigestType, ds.Digest))
			}
		case TypeRRSIG:
			for _, rr := range exportRRSIGSlice(rec.Values) {
				sb.WriteString(fmt.Sprintf("%-24s %d IN RRSIG %s %d %d %d %d %d %d %s %s\n",
					name, ttl, dns.TypeToString[rr.TypeCovered], rr.Algorithm, rr.Labels,
					rr.OrigTTL, rr.Expiration, rr.Inception, rr.KeyTag, rr.SignerName, rr.Signature))
			}
		case TypeNSEC:
			for _, n := range exportNSECSlice(rec.Values) {
				sb.WriteString(fmt.Sprintf("%-24s %d IN NSEC  %s %s\n",
					name, ttl, n.NextDomain, strings.Join(n.TypeBitMap, " ")))
			}
		case TypeNSEC3:
			for _, n := range exportNSEC3Slice(rec.Values) {
				sb.WriteString(fmt.Sprintf("%-24s %d IN NSEC3 %d %d %d %s %s %s\n",
					name, ttl, n.HashAlgorithm, n.Flags, n.Iterations, n.Salt, n.NextHash, strings.Join(n.TypeBitMap, " ")))
			}
		}
	}

	return sb.String()
}

// exportStrings extracts strings from an any-typed value ([]any or []string).
func exportStrings(v any) []string {
	switch x := v.(type) {
	case []any:
		out := make([]string, 0, len(x))
		for _, e := range x {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	case []string:
		return x
	}
	return nil
}

// exportMXSlice extracts MX entries from an any-typed value.
func exportMXSlice(v any) []MX {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]MX, 0, len(arr))
	for _, e := range arr {
		m, ok := e.(map[string]any)
		if !ok {
			continue
		}
		pref, _ := m["preference"].(float64)
		host, _ := m["host"].(string)
		out = append(out, MX{Preference: uint16(pref), Host: host})
	}
	return out
}

// exportSRVSlice extracts SRV entries from an any-typed value.
func exportSRVSlice(v any) []SRV {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]SRV, 0, len(arr))
	for _, e := range arr {
		m, ok := e.(map[string]any)
		if !ok {
			continue
		}
		prio, _ := m["priority"].(float64)
		w, _ := m["weight"].(float64)
		p, _ := m["port"].(float64)
		target, _ := m["target"].(string)
		out = append(out, SRV{Priority: uint16(prio), Weight: uint16(w), Port: uint16(p), Target: target})
	}
	return out
}

func exportCAASlice(v any) []CAARecord {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	var out []CAARecord
	for _, e := range arr {
		m, ok := e.(map[string]any)
		if !ok {
			continue
		}
		flags, _ := m["flags"].(float64)
		tag, _ := m["tag"].(string)
		val, _ := m["value"].(string)
		out = append(out, CAARecord{Flags: uint8(flags), Tag: tag, Value: val})
	}
	return out
}

func exportNAPTRSlice(v any) []NAPTRRecord {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	var out []NAPTRRecord
	for _, e := range arr {
		m, ok := e.(map[string]any)
		if !ok {
			continue
		}
		order, _ := m["order"].(float64)
		pref, _ := m["preference"].(float64)
		flags, _ := m["flags"].(string)
		svc, _ := m["service"].(string)
		re, _ := m["regexp"].(string)
		repl, _ := m["replacement"].(string)
		out = append(out, NAPTRRecord{Order: uint16(order), Preference: uint16(pref), Flags: flags, Service: svc, Regexp: re, Replacement: repl})
	}
	return out
}

func exportSSHFPSlice(v any) []SSHFPRecord {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	var out []SSHFPRecord
	for _, e := range arr {
		m, ok := e.(map[string]any)
		if !ok {
			continue
		}
		algo, _ := m["algorithm"].(float64)
		tp, _ := m["type"].(float64)
		fp, _ := m["fingerprint"].(string)
		out = append(out, SSHFPRecord{Algorithm: uint8(algo), Type: uint8(tp), Fingerprint: fp})
	}
	return out
}

func exportTLSASlice(v any) []TLSARecord {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	var out []TLSARecord
	for _, e := range arr {
		m, ok := e.(map[string]any)
		if !ok {
			continue
		}
		usage, _ := m["usage"].(float64)
		sel, _ := m["selector"].(float64)
		mt, _ := m["matching_type"].(float64)
		cert, _ := m["certificate"].(string)
		out = append(out, TLSARecord{Usage: uint8(usage), Selector: uint8(sel), MatchingType: uint8(mt), Certificate: cert})
	}
	return out
}

func exportURISlice(v any) []URIRecord {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	var out []URIRecord
	for _, e := range arr {
		m, ok := e.(map[string]any)
		if !ok {
			continue
		}
		prio, _ := m["priority"].(float64)
		w, _ := m["weight"].(float64)
		tgt, _ := m["target"].(string)
		out = append(out, URIRecord{Priority: uint16(prio), Weight: uint16(w), Target: tgt})
	}
	return out
}

func exportAFSDBSlice(v any) []AFSDBRecord {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	var out []AFSDBRecord
	for _, e := range arr {
		m, ok := e.(map[string]any)
		if !ok {
			continue
		}
		sub, _ := m["subtype"].(float64)
		host, _ := m["hostname"].(string)
		out = append(out, AFSDBRecord{Subtype: uint16(sub), Hostname: host})
	}
	return out
}

func exportRPSlice(v any) []RPRecord {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	var out []RPRecord
	for _, e := range arr {
		m, ok := e.(map[string]any)
		if !ok {
			continue
		}
		mbox, _ := m["mbox"].(string)
		txt, _ := m["txt"].(string)
		out = append(out, RPRecord{Mbox: mbox, Txt: txt})
	}
	return out
}

func exportHINFOSlice(v any) []HINFORecord {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	var out []HINFORecord
	for _, e := range arr {
		m, ok := e.(map[string]any)
		if !ok {
			continue
		}
		cpu, _ := m["cpu"].(string)
		os_, _ := m["os"].(string)
		out = append(out, HINFORecord{CPU: cpu, OS: os_})
	}
	return out
}

func exportMINFOSlice(v any) []MINFORecord {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	var out []MINFORecord
	for _, e := range arr {
		m, ok := e.(map[string]any)
		if !ok {
			continue
		}
		rm, _ := m["rmail"].(string)
		em, _ := m["email"].(string)
		out = append(out, MINFORecord{RMail: rm, Email: em})
	}
	return out
}

func exportDNSKEYSlice(v any) []DNSKEYRecord {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	var out []DNSKEYRecord
	for _, e := range arr {
		m, ok := e.(map[string]any)
		if !ok {
			continue
		}
		f, _ := m["flags"].(float64)
		p, _ := m["protocol"].(float64)
		a, _ := m["algorithm"].(float64)
		pk, _ := m["public_key"].(string)
		out = append(out, DNSKEYRecord{Flags: uint16(f), Protocol: uint8(p), Algorithm: uint8(a), PublicKey: pk})
	}
	return out
}

func exportDSSlice(v any) []DSRecord {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	var out []DSRecord
	for _, e := range arr {
		m, ok := e.(map[string]any)
		if !ok {
			continue
		}
		kt, _ := m["key_tag"].(float64)
		a, _ := m["algorithm"].(float64)
		dt, _ := m["digest_type"].(float64)
		d, _ := m["digest"].(string)
		out = append(out, DSRecord{KeyTag: uint16(kt), Algorithm: uint8(a), DigestType: uint8(dt), Digest: d})
	}
	return out
}

func exportRRSIGSlice(v any) []RRSIGRecord {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	var out []RRSIGRecord
	for _, e := range arr {
		m, ok := e.(map[string]any)
		if !ok {
			continue
		}
		tc, _ := m["type_covered"].(float64)
		a, _ := m["algorithm"].(float64)
		l, _ := m["labels"].(float64)
		ot, _ := m["orig_ttl"].(float64)
		exp, _ := m["expiration"].(float64)
		inc, _ := m["inception"].(float64)
		kt, _ := m["key_tag"].(float64)
		sn, _ := m["signer_name"].(string)
		sig, _ := m["signature"].(string)
		out = append(out, RRSIGRecord{TypeCovered: uint16(tc), Algorithm: uint8(a), Labels: uint8(l), OrigTTL: uint32(ot), Expiration: uint32(exp), Inception: uint32(inc), KeyTag: uint16(kt), SignerName: sn, Signature: sig})
	}
	return out
}

func exportNSECSlice(v any) []NSECRecord {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	var out []NSECRecord
	for _, e := range arr {
		m, ok := e.(map[string]any)
		if !ok {
			continue
		}
		nd, _ := m["next_domain"].(string)
		tbm := exportStringSliceField(m["type_bit_map"])
		out = append(out, NSECRecord{NextDomain: nd, TypeBitMap: tbm})
	}
	return out
}

func exportNSEC3Slice(v any) []NSEC3Record {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	var out []NSEC3Record
	for _, e := range arr {
		m, ok := e.(map[string]any)
		if !ok {
			continue
		}
		ha, _ := m["hash_algorithm"].(float64)
		f, _ := m["flags"].(float64)
		it, _ := m["iterations"].(float64)
		salt, _ := m["salt"].(string)
		nh, _ := m["next_hash"].(string)
		tbm := exportStringSliceField(m["type_bit_map"])
		out = append(out, NSEC3Record{HashAlgorithm: uint8(ha), Flags: uint8(f), Iterations: uint16(it), Salt: salt, NextHash: nh, TypeBitMap: tbm})
	}
	return out
}

func exportStringSliceField(v any) []string {
	switch x := v.(type) {
	case []any:
		out := make([]string, 0, len(x))
		for _, e := range x {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	case []string:
		return x
	}
	return nil
}

// GeneratePTRZoneName returns the reverse zone name for an IP.
func GeneratePTRZoneName(ip net.IP) string {
	if ip4 := ip.To4(); ip4 != nil {
		return fmt.Sprintf("%d.%d.%d.in-addr.arpa.", ip4[2], ip4[1], ip4[0])
	}
	return ""
}

// GeneratePTRRecordName returns the last octet for a PTR record.
func GeneratePTRRecordName(ip net.IP) string {
	if ip4 := ip.To4(); ip4 != nil {
		return fmt.Sprintf("%d", ip4[3])
	}
	return ""
}
