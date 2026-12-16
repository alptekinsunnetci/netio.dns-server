package dnsserver

import (
	"fmt"

	"netio.dns-server/internal/zone"

	"github.com/miekg/dns"
)

// splitTXT splits a TXT value into <=255 byte character-strings as required by
// RFC 1035. Long values such as 2048-bit DKIM keys would otherwise fail to pack
// and the whole response would be dropped.
func splitTXT(s string) []string {
	if len(s) <= 255 {
		return []string{s}
	}
	var out []string
	for len(s) > 255 {
		cut := 255
		// Do not split inside a backslash escape sequence (\DDD or \X).
		for i := cut - 1; i >= cut-3 && i >= 0; i-- {
			if s[i] == '\\' {
				cut = i
				break
			}
		}
		out = append(out, s[:cut])
		s = s[cut:]
	}
	if s != "" {
		out = append(out, s)
	}
	return out
}

func toRRType(qt uint16) zone.RRType {
	switch qt {
	case dns.TypeA:
		return zone.TypeA
	case dns.TypeAAAA:
		return zone.TypeAAAA
	case dns.TypeCNAME:
		return zone.TypeCNAME
	case dns.TypeMX:
		return zone.TypeMX
	case dns.TypeNS:
		return zone.TypeNS
	case dns.TypeTXT:
		return zone.TypeTXT
	case dns.TypeSRV:
		return zone.TypeSRV
	case dns.TypePTR:
		return zone.TypePTR
	case dns.TypeCAA:
		return zone.TypeCAA
	case dns.TypeDNAME:
		return zone.TypeDNAME
	case dns.TypeNAPTR:
		return zone.TypeNAPTR
	case dns.TypeSSHFP:
		return zone.TypeSSHFP
	case dns.TypeTLSA:
		return zone.TypeTLSA
	case dns.TypeURI:
		return zone.TypeURI
	case dns.TypeAFSDB:
		return zone.TypeAFSDB
	case dns.TypeRP:
		return zone.TypeRP
	case dns.TypeHINFO:
		return zone.TypeHINFO
	case dns.TypeLOC:
		return zone.TypeLOC
	case dns.TypeMINFO:
		return zone.TypeMINFO
	case dns.TypeMB:
		return zone.TypeMB
	case dns.TypeMG:
		return zone.TypeMG
	case dns.TypeMR:
		return zone.TypeMR
	case dns.TypeDNSKEY:
		return zone.TypeDNSKEY
	case dns.TypeDS:
		return zone.TypeDS
	case dns.TypeRRSIG:
		return zone.TypeRRSIG
	case dns.TypeNSEC:
		return zone.TypeNSEC
	case dns.TypeNSEC3:
		return zone.TypeNSEC3
	default:
		return zone.RRType("")
	}
}

func toRR(name string, rrset *zone.RRSet) []dns.RR {
	var out []dns.RR
	switch rrset.Type {
	case zone.TypeA:
		for _, ip := range rrset.A {
			r := new(dns.A)
			r.Hdr = dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: rrset.TTL}
			r.A = ip
			out = append(out, r)
		}
	case zone.TypeAAAA:
		for _, ip := range rrset.AAAA {
			r := new(dns.AAAA)
			r.Hdr = dns.RR_Header{Name: name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: rrset.TTL}
			r.AAAA = ip
			out = append(out, r)
		}
	case zone.TypeCNAME:
		r := new(dns.CNAME)
		r.Hdr = dns.RR_Header{Name: name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: rrset.TTL}
		r.Target = rrset.CNAME
		out = append(out, r)
	case zone.TypeNS:
		for _, ns := range rrset.NS {
			r := new(dns.NS)
			r.Hdr = dns.RR_Header{Name: name, Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: rrset.TTL}
			r.Ns = ns
			out = append(out, r)
		}
	case zone.TypeTXT:
		for _, s := range rrset.TXT {
			r := new(dns.TXT)
			r.Hdr = dns.RR_Header{Name: name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: rrset.TTL}
			r.Txt = splitTXT(s)
			out = append(out, r)
		}
	case zone.TypeMX:
		for _, mx := range rrset.MX {
			r := new(dns.MX)
			r.Hdr = dns.RR_Header{Name: name, Rrtype: dns.TypeMX, Class: dns.ClassINET, Ttl: rrset.TTL}
			r.Preference = mx.Preference
			r.Mx = mx.Host
			out = append(out, r)
		}
	case zone.TypeSRV:
		for _, s := range rrset.SRV {
			r := new(dns.SRV)
			r.Hdr = dns.RR_Header{Name: name, Rrtype: dns.TypeSRV, Class: dns.ClassINET, Ttl: rrset.TTL}
			r.Priority = s.Priority
			r.Weight = s.Weight
			r.Port = s.Port
			r.Target = s.Target
			out = append(out, r)
		}
	case zone.TypePTR:
		for _, ptr := range rrset.PTR {
			r := new(dns.PTR)
			r.Hdr = dns.RR_Header{Name: name, Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: rrset.TTL}
			r.Ptr = ptr
			out = append(out, r)
		}
	case zone.TypeCAA:
		for _, c := range rrset.CAA {
			r := new(dns.CAA)
			r.Hdr = dns.RR_Header{Name: name, Rrtype: dns.TypeCAA, Class: dns.ClassINET, Ttl: rrset.TTL}
			r.Flag = c.Flags
			r.Tag = c.Tag
			r.Value = c.Value
			out = append(out, r)
		}
	case zone.TypeDNAME:
		if rrset.DNAME != "" {
			r := new(dns.DNAME)
			r.Hdr = dns.RR_Header{Name: name, Rrtype: dns.TypeDNAME, Class: dns.ClassINET, Ttl: rrset.TTL}
			r.Target = rrset.DNAME
			out = append(out, r)
		}
	case zone.TypeNAPTR:
		for _, n := range rrset.NAPTR {
			r := new(dns.NAPTR)
			r.Hdr = dns.RR_Header{Name: name, Rrtype: dns.TypeNAPTR, Class: dns.ClassINET, Ttl: rrset.TTL}
			r.Order = n.Order
			r.Preference = n.Preference
			r.Flags = n.Flags
			r.Service = n.Service
			r.Regexp = n.Regexp
			r.Replacement = n.Replacement
			out = append(out, r)
		}
	case zone.TypeSSHFP:
		for _, s := range rrset.SSHFP {
			r := new(dns.SSHFP)
			r.Hdr = dns.RR_Header{Name: name, Rrtype: dns.TypeSSHFP, Class: dns.ClassINET, Ttl: rrset.TTL}
			r.Algorithm = s.Algorithm
			r.Type = s.Type
			r.FingerPrint = s.Fingerprint
			out = append(out, r)
		}
	case zone.TypeTLSA:
		for _, t := range rrset.TLSA {
			r := new(dns.TLSA)
			r.Hdr = dns.RR_Header{Name: name, Rrtype: dns.TypeTLSA, Class: dns.ClassINET, Ttl: rrset.TTL}
			r.Usage = t.Usage
			r.Selector = t.Selector
			r.MatchingType = t.MatchingType
			r.Certificate = t.Certificate
			out = append(out, r)
		}
	case zone.TypeURI:
		for _, u := range rrset.URI {
			r := new(dns.URI)
			r.Hdr = dns.RR_Header{Name: name, Rrtype: dns.TypeURI, Class: dns.ClassINET, Ttl: rrset.TTL}
			r.Priority = u.Priority
			r.Weight = u.Weight
			r.Target = u.Target
			out = append(out, r)
		}
	case zone.TypeAFSDB:
		for _, a := range rrset.AFSDB {
			r := new(dns.AFSDB)
			r.Hdr = dns.RR_Header{Name: name, Rrtype: dns.TypeAFSDB, Class: dns.ClassINET, Ttl: rrset.TTL}
			r.Subtype = a.Subtype
			r.Hostname = a.Hostname
			out = append(out, r)
		}
	case zone.TypeRP:
		for _, rp := range rrset.RP {
			r := new(dns.RP)
			r.Hdr = dns.RR_Header{Name: name, Rrtype: dns.TypeRP, Class: dns.ClassINET, Ttl: rrset.TTL}
			r.Mbox = rp.Mbox
			r.Txt = rp.Txt
			out = append(out, r)
		}
	case zone.TypeHINFO:
		for _, h := range rrset.HINFO {
			r := new(dns.HINFO)
			r.Hdr = dns.RR_Header{Name: name, Rrtype: dns.TypeHINFO, Class: dns.ClassINET, Ttl: rrset.TTL}
			r.Cpu = h.CPU
			r.Os = h.OS
			out = append(out, r)
		}
	case zone.TypeLOC:
		for _, locStr := range rrset.LOC {
			rr, err := dns.NewRR(fmt.Sprintf("%s %d IN LOC %s", name, rrset.TTL, locStr))
			if err == nil {
				out = append(out, rr)
			}
		}
	case zone.TypeMINFO:
		for _, mi := range rrset.MINFO {
			r := new(dns.MINFO)
			r.Hdr = dns.RR_Header{Name: name, Rrtype: dns.TypeMINFO, Class: dns.ClassINET, Ttl: rrset.TTL}
			r.Rmail = mi.RMail
			r.Email = mi.Email
			out = append(out, r)
		}
	case zone.TypeMB:
		for _, mb := range rrset.MB {
			r := new(dns.MB)
			r.Hdr = dns.RR_Header{Name: name, Rrtype: dns.TypeMB, Class: dns.ClassINET, Ttl: rrset.TTL}
			r.Mb = mb
			out = append(out, r)
		}
	case zone.TypeMG:
		for _, mg := range rrset.MG {
			r := new(dns.MG)
			r.Hdr = dns.RR_Header{Name: name, Rrtype: dns.TypeMG, Class: dns.ClassINET, Ttl: rrset.TTL}
			r.Mg = mg
			out = append(out, r)
		}
	case zone.TypeMR:
		for _, mr := range rrset.MR {
			r := new(dns.MR)
			r.Hdr = dns.RR_Header{Name: name, Rrtype: dns.TypeMR, Class: dns.ClassINET, Ttl: rrset.TTL}
			r.Mr = mr
			out = append(out, r)
		}
	case zone.TypeDNSKEY:
		for _, dk := range rrset.DNSKEY {
			r := new(dns.DNSKEY)
			r.Hdr = dns.RR_Header{Name: name, Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: rrset.TTL}
			r.Flags = dk.Flags
			r.Protocol = dk.Protocol
			r.Algorithm = dk.Algorithm
			r.PublicKey = dk.PublicKey
			out = append(out, r)
		}
	case zone.TypeDS:
		for _, ds := range rrset.DS {
			r := new(dns.DS)
			r.Hdr = dns.RR_Header{Name: name, Rrtype: dns.TypeDS, Class: dns.ClassINET, Ttl: rrset.TTL}
			r.KeyTag = ds.KeyTag
			r.Algorithm = ds.Algorithm
			r.DigestType = ds.DigestType
			r.Digest = ds.Digest
			out = append(out, r)
		}
	case zone.TypeRRSIG:
		for _, sig := range rrset.RRSIG {
			r := new(dns.RRSIG)
			r.Hdr = dns.RR_Header{Name: name, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: rrset.TTL}
			r.TypeCovered = sig.TypeCovered
			r.Algorithm = sig.Algorithm
			r.Labels = sig.Labels
			r.OrigTtl = sig.OrigTTL
			r.Expiration = sig.Expiration
			r.Inception = sig.Inception
			r.KeyTag = sig.KeyTag
			r.SignerName = sig.SignerName
			r.Signature = sig.Signature
			out = append(out, r)
		}
	case zone.TypeNSEC:
		for _, nsec := range rrset.NSEC {
			r := new(dns.NSEC)
			r.Hdr = dns.RR_Header{Name: name, Rrtype: dns.TypeNSEC, Class: dns.ClassINET, Ttl: rrset.TTL}
			r.NextDomain = nsec.NextDomain
			for _, t := range nsec.TypeBitMap {
				if qt, ok := dns.StringToType[t]; ok {
					r.TypeBitMap = append(r.TypeBitMap, qt)
				}
			}
			out = append(out, r)
		}
	case zone.TypeNSEC3:
		for _, n3 := range rrset.NSEC3 {
			r := new(dns.NSEC3)
			r.Hdr = dns.RR_Header{Name: name, Rrtype: dns.TypeNSEC3, Class: dns.ClassINET, Ttl: rrset.TTL}
			r.Hash = n3.HashAlgorithm
			r.Flags = n3.Flags
			r.Iterations = n3.Iterations
			r.Salt = n3.Salt
			r.NextDomain = n3.NextHash
			for _, t := range n3.TypeBitMap {
				if qt, ok := dns.StringToType[t]; ok {
					r.TypeBitMap = append(r.TypeBitMap, qt)
				}
			}
			out = append(out, r)
		}
	}
	return out
}
