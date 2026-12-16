package zone

import (
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/miekg/dns"
)

// Normalized to lowercase internally; external wire preserves qname case.

type ZoneFile struct {
	Zone       string      `json:"zone"`
	Serial     uint32      `json:"serial"`
	TTLDefault uint32      `json:"ttl_default"`
	SOA        SOA         `json:"soa"`
	NS         []string    `json:"ns"`
	Records    []RawRecord `json:"records"`
}

type SOA struct {
	MName       string `json:"mname"`
	RName       string `json:"rname"`
	Refresh     uint32 `json:"refresh"`
	Retry       uint32 `json:"retry"`
	Expire      uint32 `json:"expire"`
	NegativeTTL uint32 `json:"negative_ttl"`
}

type RawRecord struct {
	Name   string         `json:"name"`
	Type   string         `json:"type"`
	TTL    *uint32        `json:"ttl,omitempty"`
	Value  string         `json:"value,omitempty"`  // for CNAME/DNAME
	Values any            `json:"values,omitempty"` // []string or []struct depending on type
	Geo    map[string]any `json:"geo,omitempty"`    // country code -> values (GeoDNS)
}

// Indexed zone in memory.
type RRType string

const (
	TypeA      RRType = "A"
	TypeAAAA   RRType = "AAAA"
	TypeCNAME  RRType = "CNAME"
	TypeMX     RRType = "MX"
	TypeNS     RRType = "NS"
	TypeTXT    RRType = "TXT"
	TypeSRV    RRType = "SRV"
	TypePTR    RRType = "PTR"
	TypeCAA    RRType = "CAA"
	TypeDNAME  RRType = "DNAME"
	TypeNAPTR  RRType = "NAPTR"
	TypeSSHFP  RRType = "SSHFP"
	TypeTLSA   RRType = "TLSA"
	TypeURI    RRType = "URI"
	TypeAFSDB  RRType = "AFSDB"
	TypeRP     RRType = "RP"
	TypeHINFO  RRType = "HINFO"
	TypeLOC    RRType = "LOC"
	TypeMINFO  RRType = "MINFO"
	TypeMB     RRType = "MB"
	TypeMG     RRType = "MG"
	TypeMR     RRType = "MR"
	TypeDNSKEY RRType = "DNSKEY"
	TypeDS     RRType = "DS"
	TypeRRSIG  RRType = "RRSIG"
	TypeNSEC   RRType = "NSEC"
	TypeNSEC3  RRType = "NSEC3"
)

type RRSet struct {
	Type RRType
	TTL  uint32
	// Canonical RDATA kept as strings or concrete structs for MX/SRV.
	A      []net.IP
	AAAA   []net.IP
	CNAME  string // FQDN
	NS     []string
	TXT    []string
	MX     []MX
	SRV    []SRV
	PTR    []string
	CAA    []CAARecord
	DNAME  string
	NAPTR  []NAPTRRecord
	SSHFP  []SSHFPRecord
	TLSA   []TLSARecord
	URI    []URIRecord
	AFSDB  []AFSDBRecord
	RP     []RPRecord
	HINFO  []HINFORecord
	LOC    []string
	MINFO  []MINFORecord
	MB     []string
	MG     []string
	MR     []string
	DNSKEY []DNSKEYRecord
	DS     []DSRecord
	RRSIG  []RRSIGRecord
	NSEC   []NSECRecord
	NSEC3  []NSEC3Record
}

type MX struct {
	Preference uint16 `json:"preference"`
	Host       string `json:"host"`
}

type SRV struct {
	Priority uint16 `json:"priority"`
	Weight   uint16 `json:"weight"`
	Port     uint16 `json:"port"`
	Target   string `json:"target"`
}

type CAARecord struct {
	Flags uint8  `json:"flags"`
	Tag   string `json:"tag"`
	Value string `json:"value"`
}

type NAPTRRecord struct {
	Order       uint16 `json:"order"`
	Preference  uint16 `json:"preference"`
	Flags       string `json:"flags"`
	Service     string `json:"service"`
	Regexp      string `json:"regexp"`
	Replacement string `json:"replacement"`
}

type SSHFPRecord struct {
	Algorithm   uint8  `json:"algorithm"`
	Type        uint8  `json:"type"`
	Fingerprint string `json:"fingerprint"`
}

type TLSARecord struct {
	Usage        uint8  `json:"usage"`
	Selector     uint8  `json:"selector"`
	MatchingType uint8  `json:"matching_type"`
	Certificate  string `json:"certificate"`
}

type URIRecord struct {
	Priority uint16 `json:"priority"`
	Weight   uint16 `json:"weight"`
	Target   string `json:"target"`
}

type AFSDBRecord struct {
	Subtype  uint16 `json:"subtype"`
	Hostname string `json:"hostname"`
}

type RPRecord struct {
	Mbox string `json:"mbox"`
	Txt  string `json:"txt"`
}

type HINFORecord struct {
	CPU string `json:"cpu"`
	OS  string `json:"os"`
}

type MINFORecord struct {
	RMail string `json:"rmail"`
	Email string `json:"email"`
}

type DNSKEYRecord struct {
	Flags     uint16 `json:"flags"`
	Protocol  uint8  `json:"protocol"`
	Algorithm uint8  `json:"algorithm"`
	PublicKey string `json:"public_key"`
}

type DSRecord struct {
	KeyTag     uint16 `json:"key_tag"`
	Algorithm  uint8  `json:"algorithm"`
	DigestType uint8  `json:"digest_type"`
	Digest     string `json:"digest"`
}

type RRSIGRecord struct {
	TypeCovered uint16 `json:"type_covered"`
	Algorithm   uint8  `json:"algorithm"`
	Labels      uint8  `json:"labels"`
	OrigTTL     uint32 `json:"orig_ttl"`
	Expiration  uint32 `json:"expiration"`
	Inception   uint32 `json:"inception"`
	KeyTag      uint16 `json:"key_tag"`
	SignerName  string `json:"signer_name"`
	Signature   string `json:"signature"`
}

type NSECRecord struct {
	NextDomain string   `json:"next_domain"`
	TypeBitMap []string `json:"type_bit_map"`
}

type NSEC3Record struct {
	HashAlgorithm uint8    `json:"hash_algorithm"`
	Flags         uint8    `json:"flags"`
	Iterations    uint16   `json:"iterations"`
	Salt          string   `json:"salt"`
	NextHash      string   `json:"next_hash"`
	TypeBitMap    []string `json:"type_bit_map"`
}

type ZoneIndex struct {
	ZoneFQDN string
	Serial   uint32
	SOA      SOA
	TTLDef   uint32
	// name(lowercase FQDN) -> type -> RRSet
	ByName map[string]map[RRType]*RRSet
	// GeoDNS: name -> type -> country_code -> RRSet
	GeoByName map[string]map[RRType]map[string]*RRSet
	// Exists holds every owner name in the zone plus all empty non-terminals
	// (names that only exist because something below them exists).
	Exists map[string]struct{}
	// Cuts holds delegation points: names below the apex that carry NS records.
	Cuts map[string]struct{}
	// RecordCount is the number of record entries in the zone file (excluding SOA and apex NS).
	RecordCount int
}

// NameExists reports whether name (lowercase FQDN) exists in the zone, either
// with records or as an empty non-terminal.
func (z *ZoneIndex) NameExists(name string) bool {
	if _, ok := z.ByName[name]; ok {
		return true
	}
	_, ok := z.Exists[name]
	return ok
}

// FindCut returns the closest delegation point at or above name (but below the
// apex), or "" if name is not inside a delegated sub-zone.
func (z *ZoneIndex) FindCut(name string) string {
	if len(z.Cuts) == 0 {
		return ""
	}
	cur := name
	for cur != z.ZoneFQDN && strings.HasSuffix(cur, "."+z.ZoneFQDN) {
		if _, ok := z.Cuts[cur]; ok {
			return cur
		}
		i := strings.IndexByte(cur, '.')
		if i < 0 {
			break
		}
		cur = cur[i+1:]
	}
	return ""
}

func (z *ZoneFile) Validate() error {
	if z == nil {
		return errors.New("nil zone")
	}
	if z.Zone == "" {
		return errors.New("zone is required")
	}
	if !strings.HasSuffix(z.Zone, ".") {
		z.Zone += "."
	}
	if z.SOA.MName == "" || z.SOA.RName == "" {
		return errors.New("soa.mname and soa.rname required")
	}
	if len(z.NS) == 0 {
		return errors.New("at least one NS required")
	}
	return nil
}

func NormalizeFQDN(name string, zone string) string {
	if name == "@" || name == "" {
		return strings.ToLower(zone)
	}
	if strings.HasSuffix(name, ".") {
		return strings.ToLower(name)
	}
	return strings.ToLower(name + "." + zone)
}

func MustFQDN(name string) string {
	if name == "" {
		return name
	}
	if strings.HasSuffix(name, ".") {
		return name
	}
	return name + "."
}

func ensureTTL(ttl *uint32, def uint32) uint32 {
	if ttl == nil || *ttl == 0 {
		return def
	}
	return *ttl
}

func (z *ZoneFile) ToIndex() (*ZoneIndex, error) {
	if err := z.Validate(); err != nil {
		return nil, err
	}
	zoneFQDN := MustFQDN(z.Zone)
	idx := &ZoneIndex{
		ZoneFQDN:    strings.ToLower(zoneFQDN),
		Serial:      z.Serial,
		SOA:         z.SOA,
		TTLDef:      z.TTLDefault,
		ByName:      make(map[string]map[RRType]*RRSet),
		GeoByName:   make(map[string]map[RRType]map[string]*RRSet),
		RecordCount: len(z.Records),
	}

	// Add NS at apex as RRSet
	if len(z.NS) > 0 {
		name := strings.ToLower(zoneFQDN)
		m := ensureName(idx.ByName, name)
		m[TypeNS] = &RRSet{Type: TypeNS, TTL: ttlOrDef(nil, z.TTLDefault), NS: normalizeFQDNs(z.NS)}
	}

	// Iterate records
	for _, r := range z.Records {
		rt := RRType(strings.ToUpper(r.Type))
		fqdn := NormalizeFQDN(r.Name, zoneFQDN)
		m := ensureName(idx.ByName, fqdn)
		ttl := ensureTTL(r.TTL, z.TTLDefault)
		switch rt {
		case TypeCNAME:
			if r.Value == "" {
				return nil, fmt.Errorf("CNAME requires value for %s", fqdn)
			}
			if hasOtherTypes(m) {
				return nil, fmt.Errorf("CNAME must be unique at name %s", fqdn)
			}
			m[TypeCNAME] = &RRSet{Type: TypeCNAME, TTL: ttl, CNAME: NormalizeFQDN(r.Value, zoneFQDN)}
		case TypeA:
			ips, err := toStringSlice(r.Values)
			if err != nil {
				return nil, err
			}
			var list []net.IP
			for _, s := range ips {
				ip := net.ParseIP(s)
				if ip == nil || ip.To4() == nil {
					return nil, fmt.Errorf("invalid A ip %s", s)
				}
				list = append(list, ip.To4())
			}
			appendRRSet(m, TypeA, ttl).A = append(appendRRSet(m, TypeA, ttl).A, list...)
		case TypeAAAA:
			ips, err := toStringSlice(r.Values)
			if err != nil {
				return nil, err
			}
			var list []net.IP
			for _, s := range ips {
				ip := net.ParseIP(s)
				if ip == nil || ip.To16() == nil || ip.To4() != nil {
					return nil, fmt.Errorf("invalid AAAA ip %s", s)
				}
				list = append(list, ip)
			}
			appendRRSet(m, TypeAAAA, ttl).AAAA = append(appendRRSet(m, TypeAAAA, ttl).AAAA, list...)
		case TypeTXT:
			vals, err := toStringSlice(r.Values)
			if err != nil {
				return nil, err
			}
			appendRRSet(m, TypeTXT, ttl).TXT = append(appendRRSet(m, TypeTXT, ttl).TXT, vals...)
		case TypeNS:
			vals, err := toStringSlice(r.Values)
			if err != nil {
				return nil, err
			}
			appendRRSet(m, TypeNS, ttl).NS = append(appendRRSet(m, TypeNS, ttl).NS, normalizeFQDNs(vals)...)
		case TypeMX:
			mxs, err := toMXSlice(r.Values)
			if err != nil {
				return nil, err
			}
			for i := range mxs {
				mxs[i].Host = strings.ToLower(MustFQDN(mxs[i].Host))
			}
			appendRRSet(m, TypeMX, ttl).MX = append(appendRRSet(m, TypeMX, ttl).MX, mxs...)
		case TypeSRV:
			srvs, err := toSRVSlice(r.Values)
			if err != nil {
				return nil, err
			}
			for i := range srvs {
				srvs[i].Target = strings.ToLower(MustFQDN(srvs[i].Target))
			}
			appendRRSet(m, TypeSRV, ttl).SRV = append(appendRRSet(m, TypeSRV, ttl).SRV, srvs...)
		case TypePTR:
			vals, err := toStringSlice(r.Values)
			if err != nil {
				return nil, err
			}
			appendRRSet(m, TypePTR, ttl).PTR = append(appendRRSet(m, TypePTR, ttl).PTR, normalizeFQDNs(vals)...)
		case TypeDNAME:
			if r.Value == "" {
				return nil, fmt.Errorf("DNAME requires value for %s", fqdn)
			}
			if hasOtherTypes(m) {
				return nil, fmt.Errorf("DNAME must be unique at name %s", fqdn)
			}
			m[TypeDNAME] = &RRSet{Type: TypeDNAME, TTL: ttl, DNAME: NormalizeFQDN(r.Value, zoneFQDN)}
		case TypeMB:
			vals, err := toStringSlice(r.Values)
			if err != nil {
				return nil, err
			}
			appendRRSet(m, TypeMB, ttl).MB = append(appendRRSet(m, TypeMB, ttl).MB, normalizeFQDNs(vals)...)
		case TypeMG:
			vals, err := toStringSlice(r.Values)
			if err != nil {
				return nil, err
			}
			appendRRSet(m, TypeMG, ttl).MG = append(appendRRSet(m, TypeMG, ttl).MG, normalizeFQDNs(vals)...)
		case TypeMR:
			vals, err := toStringSlice(r.Values)
			if err != nil {
				return nil, err
			}
			appendRRSet(m, TypeMR, ttl).MR = append(appendRRSet(m, TypeMR, ttl).MR, normalizeFQDNs(vals)...)
		case TypeLOC:
			vals, err := toStringSlice(r.Values)
			if err != nil {
				return nil, err
			}
			appendRRSet(m, TypeLOC, ttl).LOC = append(appendRRSet(m, TypeLOC, ttl).LOC, vals...)
		case TypeCAA:
			caas, err := toCAASlice(r.Values)
			if err != nil {
				return nil, err
			}
			appendRRSet(m, TypeCAA, ttl).CAA = append(appendRRSet(m, TypeCAA, ttl).CAA, caas...)
		case TypeNAPTR:
			naptrs, err := toNAPTRSlice(r.Values)
			if err != nil {
				return nil, err
			}
			appendRRSet(m, TypeNAPTR, ttl).NAPTR = append(appendRRSet(m, TypeNAPTR, ttl).NAPTR, naptrs...)
		case TypeSSHFP:
			sshfps, err := toSSHFPSlice(r.Values)
			if err != nil {
				return nil, err
			}
			appendRRSet(m, TypeSSHFP, ttl).SSHFP = append(appendRRSet(m, TypeSSHFP, ttl).SSHFP, sshfps...)
		case TypeTLSA:
			tlsas, err := toTLSASlice(r.Values)
			if err != nil {
				return nil, err
			}
			appendRRSet(m, TypeTLSA, ttl).TLSA = append(appendRRSet(m, TypeTLSA, ttl).TLSA, tlsas...)
		case TypeURI:
			uris, err := toURISlice(r.Values)
			if err != nil {
				return nil, err
			}
			appendRRSet(m, TypeURI, ttl).URI = append(appendRRSet(m, TypeURI, ttl).URI, uris...)
		case TypeAFSDB:
			as, err := toAFSDBSlice(r.Values)
			if err != nil {
				return nil, err
			}
			for i := range as {
				as[i].Hostname = strings.ToLower(MustFQDN(as[i].Hostname))
			}
			appendRRSet(m, TypeAFSDB, ttl).AFSDB = append(appendRRSet(m, TypeAFSDB, ttl).AFSDB, as...)
		case TypeRP:
			rps, err := toRPSlice(r.Values)
			if err != nil {
				return nil, err
			}
			for i := range rps {
				rps[i].Mbox = strings.ToLower(MustFQDN(rps[i].Mbox))
				rps[i].Txt = strings.ToLower(MustFQDN(rps[i].Txt))
			}
			appendRRSet(m, TypeRP, ttl).RP = append(appendRRSet(m, TypeRP, ttl).RP, rps...)
		case TypeHINFO:
			hs, err := toHINFOSlice(r.Values)
			if err != nil {
				return nil, err
			}
			appendRRSet(m, TypeHINFO, ttl).HINFO = append(appendRRSet(m, TypeHINFO, ttl).HINFO, hs...)
		case TypeMINFO:
			ms, err := toMINFOSlice(r.Values)
			if err != nil {
				return nil, err
			}
			for i := range ms {
				ms[i].RMail = strings.ToLower(MustFQDN(ms[i].RMail))
				ms[i].Email = strings.ToLower(MustFQDN(ms[i].Email))
			}
			appendRRSet(m, TypeMINFO, ttl).MINFO = append(appendRRSet(m, TypeMINFO, ttl).MINFO, ms...)
		case TypeDNSKEY:
			dks, err := toDNSKEYSlice(r.Values)
			if err != nil {
				return nil, err
			}
			appendRRSet(m, TypeDNSKEY, ttl).DNSKEY = append(appendRRSet(m, TypeDNSKEY, ttl).DNSKEY, dks...)
		case TypeDS:
			dss, err := toDSSlice(r.Values)
			if err != nil {
				return nil, err
			}
			appendRRSet(m, TypeDS, ttl).DS = append(appendRRSet(m, TypeDS, ttl).DS, dss...)
		case TypeRRSIG:
			sigs, err := toRRSIGSlice(r.Values)
			if err != nil {
				return nil, err
			}
			appendRRSet(m, TypeRRSIG, ttl).RRSIG = append(appendRRSet(m, TypeRRSIG, ttl).RRSIG, sigs...)
		case TypeNSEC:
			nsecs, err := toNSECSlice(r.Values)
			if err != nil {
				return nil, err
			}
			appendRRSet(m, TypeNSEC, ttl).NSEC = append(appendRRSet(m, TypeNSEC, ttl).NSEC, nsecs...)
		case TypeNSEC3:
			n3s, err := toNSEC3Slice(r.Values)
			if err != nil {
				return nil, err
			}
			appendRRSet(m, TypeNSEC3, ttl).NSEC3 = append(appendRRSet(m, TypeNSEC3, ttl).NSEC3, n3s...)
		default:
			return nil, fmt.Errorf("unsupported type: %s", r.Type)
		}

		// Parse Geo records if present
		if len(r.Geo) > 0 && rt != TypeCNAME && rt != TypeDNAME {
			for country, geoValues := range r.Geo {
				country = strings.ToUpper(country)
				geoRRSet, err := buildGeoRRSet(rt, ttl, geoValues, zoneFQDN)
				if err != nil {
					return nil, fmt.Errorf("geo[%s] for %s: %w", country, fqdn, err)
				}
				ensureGeoName(idx.GeoByName, fqdn, rt)[country] = geoRRSet
			}
		}
	}

	if err := idx.finalize(); err != nil {
		return nil, err
	}
	return idx, nil
}

// finalize validates cross-record constraints and builds the helper indexes.
func (idx *ZoneIndex) finalize() error {
	idx.Exists = make(map[string]struct{}, len(idx.ByName))
	idx.Cuts = make(map[string]struct{})
	apex := idx.ZoneFQDN
	for name, types := range idx.ByName {
		if name != apex && !strings.HasSuffix(name, "."+apex) {
			return fmt.Errorf("record %s is outside of zone %s", name, apex)
		}
		// CNAME cannot coexist with other data (RFC 1034 §3.6.2); DNSSEC
		// records are the only exception (RFC 4035).
		if _, ok := types[TypeCNAME]; ok {
			for t := range types {
				switch t {
				case TypeCNAME, TypeRRSIG, TypeNSEC, TypeNSEC3:
				default:
					return fmt.Errorf("CNAME at %s cannot coexist with %s records", name, t)
				}
			}
			if name == apex {
				return fmt.Errorf("CNAME is not allowed at the zone apex (%s)", apex)
			}
		}
		if name != apex && isDelegationOnly(types) {
			idx.Cuts[name] = struct{}{}
		}
		// Register the name and all its ancestors below the apex (empty non-terminals).
		cur := name
		for {
			idx.Exists[cur] = struct{}{}
			if cur == apex {
				break
			}
			i := strings.IndexByte(cur, '.')
			if i < 0 {
				break
			}
			cur = cur[i+1:]
			if len(cur) < len(apex) {
				break
			}
		}
	}
	return nil
}

// isDelegationOnly reports whether a name holds only delegation data (NS plus
// optional DS/DNSSEC records). Names that also carry authoritative data such as
// A records are answered authoritatively instead of being treated as a zone cut;
// this keeps hand-written zones with stray NS records at host names working.
func isDelegationOnly(types map[RRType]*RRSet) bool {
	if _, ok := types[TypeNS]; !ok {
		return false
	}
	for t := range types {
		switch t {
		case TypeNS, TypeDS, TypeRRSIG, TypeNSEC, TypeNSEC3:
		default:
			return false
		}
	}
	return true
}

// ValidateRecord performs stricter checks than ToIndex for records entered
// through the API, catching common data-entry mistakes.
func ValidateRecord(r RawRecord) error {
	rt := strings.ToUpper(strings.TrimSpace(r.Type))
	if rt == "" {
		return errors.New("record type is required")
	}
	name := strings.TrimSpace(r.Name)
	if name != "@" && name != "" {
		check := strings.TrimPrefix(name, "*.")
		if name == "*" {
			check = ""
		}
		if check != "" {
			if _, ok := dns.IsDomainName(check); !ok || !HostnameChars(check, false) {
				return fmt.Errorf("invalid record name %q", r.Name)
			}
		}
	}
	isIP := func(s string) bool { return net.ParseIP(strings.TrimSuffix(strings.TrimSpace(s), ".")) != nil }
	checkHost := func(what, h string) error {
		h = strings.TrimSpace(h)
		if h == "@" || h == "." {
			return nil
		}
		if isIP(h) {
			return fmt.Errorf("%s must be a host name, not an IP address (%s)", what, h)
		}
		if _, ok := dns.IsDomainName(h); !ok || !HostnameChars(h, false) {
			return fmt.Errorf("%s is not a valid host name (%s)", what, h)
		}
		return nil
	}
	switch rt {
	case "CNAME", "DNAME":
		if err := checkHost(rt+" target", r.Value); err != nil {
			return err
		}
	case "NS", "PTR":
		vals, _ := toStringSlice(r.Values)
		for _, v := range vals {
			if err := checkHost(rt+" value", v); err != nil {
				return err
			}
		}
	case "MX":
		mxs, _ := toMXSlice(r.Values)
		for _, m := range mxs {
			if err := checkHost("MX host", m.Host); err != nil {
				return err
			}
		}
	case "SRV":
		srvs, _ := toSRVSlice(r.Values)
		for _, s := range srvs {
			if err := checkHost("SRV target", s.Target); err != nil {
				return err
			}
		}
	}
	if r.TTL != nil && *r.TTL > 2147483647 {
		return errors.New("TTL out of range")
	}
	return nil
}

func ensureGeoName(gbn map[string]map[RRType]map[string]*RRSet, name string, rt RRType) map[string]*RRSet {
	if gbn[name] == nil {
		gbn[name] = make(map[RRType]map[string]*RRSet)
	}
	if gbn[name][rt] == nil {
		gbn[name][rt] = make(map[string]*RRSet)
	}
	return gbn[name][rt]
}

func buildGeoRRSet(rt RRType, ttl uint32, values any, zoneFQDN string) (*RRSet, error) {
	rs := &RRSet{Type: rt, TTL: ttl}
	switch rt {
	case TypeA:
		ips, err := toStringSlice(values)
		if err != nil {
			return nil, err
		}
		for _, s := range ips {
			ip := net.ParseIP(s)
			if ip == nil || ip.To4() == nil {
				return nil, fmt.Errorf("invalid A ip %s", s)
			}
			rs.A = append(rs.A, ip.To4())
		}
	case TypeAAAA:
		ips, err := toStringSlice(values)
		if err != nil {
			return nil, err
		}
		for _, s := range ips {
			ip := net.ParseIP(s)
			if ip == nil || ip.To16() == nil || ip.To4() != nil {
				return nil, fmt.Errorf("invalid AAAA ip %s", s)
			}
			rs.AAAA = append(rs.AAAA, ip)
		}
	case TypeTXT:
		vals, err := toStringSlice(values)
		if err != nil {
			return nil, err
		}
		rs.TXT = vals
	case TypeNS:
		vals, err := toStringSlice(values)
		if err != nil {
			return nil, err
		}
		rs.NS = normalizeFQDNs(vals)
	case TypeMX:
		mxs, err := toMXSlice(values)
		if err != nil {
			return nil, err
		}
		for i := range mxs {
			mxs[i].Host = strings.ToLower(MustFQDN(mxs[i].Host))
		}
		rs.MX = mxs
	case TypeSRV:
		srvs, err := toSRVSlice(values)
		if err != nil {
			return nil, err
		}
		for i := range srvs {
			srvs[i].Target = strings.ToLower(MustFQDN(srvs[i].Target))
		}
		rs.SRV = srvs
	case TypePTR:
		vals, err := toStringSlice(values)
		if err != nil {
			return nil, err
		}
		rs.PTR = normalizeFQDNs(vals)
	case TypeCAA:
		caas, err := toCAASlice(values)
		if err != nil {
			return nil, err
		}
		rs.CAA = caas
	case TypeNAPTR:
		naptrs, err := toNAPTRSlice(values)
		if err != nil {
			return nil, err
		}
		rs.NAPTR = naptrs
	case TypeURI:
		uris, err := toURISlice(values)
		if err != nil {
			return nil, err
		}
		rs.URI = uris
	case TypeSSHFP:
		sshfps, err := toSSHFPSlice(values)
		if err != nil {
			return nil, err
		}
		rs.SSHFP = sshfps
	case TypeTLSA:
		tlsas, err := toTLSASlice(values)
		if err != nil {
			return nil, err
		}
		rs.TLSA = tlsas
	case TypeAFSDB:
		afsdbs, err := toAFSDBSlice(values)
		if err != nil {
			return nil, err
		}
		rs.AFSDB = afsdbs
	case TypeLOC:
		vals, err := toStringSlice(values)
		if err != nil {
			return nil, err
		}
		rs.LOC = vals
	case TypeRP:
		rps, err := toRPSlice(values)
		if err != nil {
			return nil, err
		}
		rs.RP = rps
	case TypeHINFO:
		hinfos, err := toHINFOSlice(values)
		if err != nil {
			return nil, err
		}
		rs.HINFO = hinfos
	case TypeMINFO:
		minfos, err := toMINFOSlice(values)
		if err != nil {
			return nil, err
		}
		rs.MINFO = minfos
	case TypeMB:
		vals, err := toStringSlice(values)
		if err != nil {
			return nil, err
		}
		rs.MB = normalizeFQDNs(vals)
	case TypeMG:
		vals, err := toStringSlice(values)
		if err != nil {
			return nil, err
		}
		rs.MG = normalizeFQDNs(vals)
	case TypeMR:
		vals, err := toStringSlice(values)
		if err != nil {
			return nil, err
		}
		rs.MR = normalizeFQDNs(vals)
	case TypeDNSKEY:
		keys, err := toDNSKEYSlice(values)
		if err != nil {
			return nil, err
		}
		rs.DNSKEY = keys
	case TypeDS:
		dss, err := toDSSlice(values)
		if err != nil {
			return nil, err
		}
		rs.DS = dss
	case TypeRRSIG:
		rrsigs, err := toRRSIGSlice(values)
		if err != nil {
			return nil, err
		}
		rs.RRSIG = rrsigs
	case TypeNSEC:
		nsecs, err := toNSECSlice(values)
		if err != nil {
			return nil, err
		}
		rs.NSEC = nsecs
	case TypeNSEC3:
		nsec3s, err := toNSEC3Slice(values)
		if err != nil {
			return nil, err
		}
		rs.NSEC3 = nsec3s
	default:
		return nil, fmt.Errorf("geo not supported for type %s", rt)
	}
	return rs, nil
}

func ensureName(by map[string]map[RRType]*RRSet, name string) map[RRType]*RRSet {
	if by[name] == nil {
		by[name] = make(map[RRType]*RRSet)
	}
	return by[name]
}

func appendRRSet(m map[RRType]*RRSet, t RRType, ttl uint32) *RRSet {
	if m[t] == nil {
		m[t] = &RRSet{Type: t, TTL: ttl}
	}
	if m[t].TTL > ttl {
		m[t].TTL = ttl
	}
	return m[t]
}

func normalizeFQDNs(v []string) []string {
	out := make([]string, 0, len(v))
	for _, s := range v {
		out = append(out, strings.ToLower(MustFQDN(s)))
	}
	return out
}

func ttlOrDef(ttl *uint32, def uint32) uint32 { return ensureTTL(ttl, def) }

func hasOtherTypes(m map[RRType]*RRSet) bool {
	if len(m) == 0 {
		return false
	}
	if len(m) == 1 {
		_, hasCNAME := m[TypeCNAME]
		_, hasDNAME := m[TypeDNAME]
		if hasCNAME || hasDNAME {
			return false
		}
	}
	return true
}

func toStringSlice(v any) ([]string, error) {
	switch x := v.(type) {
	case []any:
		res := make([]string, 0, len(x))
		for _, e := range x {
			s, ok := e.(string)
			if !ok {
				return nil, errors.New("expected string in values")
			}
			res = append(res, s)
		}
		return res, nil
	case nil:
		return nil, errors.New("values missing")
	default:
		return nil, errors.New("invalid values type")
	}
}

func toMXSlice(v any) ([]MX, error) {
	arr, ok := v.([]any)
	if !ok {
		return nil, errors.New("values must be array for MX")
	}
	out := make([]MX, 0, len(arr))
	for _, e := range arr {
		m, ok := e.(map[string]any)
		if !ok {
			return nil, errors.New("MX value must be object")
		}
		prefF, ok1 := m["preference"].(float64)
		hostS, ok2 := m["host"].(string)
		if !ok1 || !ok2 {
			return nil, errors.New("MX requires preference and host")
		}
		out = append(out, MX{Preference: uint16(prefF), Host: hostS})
	}
	return out, nil
}

func toSRVSlice(v any) ([]SRV, error) {
	arr, ok := v.([]any)
	if !ok {
		return nil, errors.New("values must be array for SRV")
	}
	out := make([]SRV, 0, len(arr))
	for _, e := range arr {
		s, ok := e.(map[string]any)
		if !ok {
			return nil, errors.New("SRV value must be object")
		}
		prio, ok1 := s["priority"].(float64)
		w, ok2 := s["weight"].(float64)
		p, ok3 := s["port"].(float64)
		target, ok4 := s["target"].(string)
		if !ok1 || !ok2 || !ok3 || !ok4 {
			return nil, errors.New("SRV requires priority, weight, port, target")
		}
		out = append(out, SRV{Priority: uint16(prio), Weight: uint16(w), Port: uint16(p), Target: target})
	}
	return out, nil
}

func toCAASlice(v any) ([]CAARecord, error) {
	arr, ok := v.([]any)
	if !ok {
		return nil, errors.New("values must be array for CAA")
	}
	out := make([]CAARecord, 0, len(arr))
	for _, e := range arr {
		m, ok := e.(map[string]any)
		if !ok {
			return nil, errors.New("CAA value must be object")
		}
		flags, ok1 := m["flags"].(float64)
		tag, ok2 := m["tag"].(string)
		val, ok3 := m["value"].(string)
		if !ok1 || !ok2 || !ok3 {
			return nil, errors.New("CAA requires flags, tag, value")
		}
		out = append(out, CAARecord{Flags: uint8(flags), Tag: tag, Value: val})
	}
	return out, nil
}

func toNAPTRSlice(v any) ([]NAPTRRecord, error) {
	arr, ok := v.([]any)
	if !ok {
		return nil, errors.New("values must be array for NAPTR")
	}
	out := make([]NAPTRRecord, 0, len(arr))
	for _, e := range arr {
		m, ok := e.(map[string]any)
		if !ok {
			return nil, errors.New("NAPTR value must be object")
		}
		order, ok1 := m["order"].(float64)
		pref, ok2 := m["preference"].(float64)
		flags, _ := m["flags"].(string)
		service, _ := m["service"].(string)
		regexp, _ := m["regexp"].(string)
		replacement, _ := m["replacement"].(string)
		if !ok1 || !ok2 {
			return nil, errors.New("NAPTR requires order and preference")
		}
		out = append(out, NAPTRRecord{Order: uint16(order), Preference: uint16(pref), Flags: flags, Service: service, Regexp: regexp, Replacement: replacement})
	}
	return out, nil
}

func toSSHFPSlice(v any) ([]SSHFPRecord, error) {
	arr, ok := v.([]any)
	if !ok {
		return nil, errors.New("values must be array for SSHFP")
	}
	out := make([]SSHFPRecord, 0, len(arr))
	for _, e := range arr {
		m, ok := e.(map[string]any)
		if !ok {
			return nil, errors.New("SSHFP value must be object")
		}
		algo, ok1 := m["algorithm"].(float64)
		tp, ok2 := m["type"].(float64)
		fp, ok3 := m["fingerprint"].(string)
		if !ok1 || !ok2 || !ok3 {
			return nil, errors.New("SSHFP requires algorithm, type, fingerprint")
		}
		out = append(out, SSHFPRecord{Algorithm: uint8(algo), Type: uint8(tp), Fingerprint: fp})
	}
	return out, nil
}

func toTLSASlice(v any) ([]TLSARecord, error) {
	arr, ok := v.([]any)
	if !ok {
		return nil, errors.New("values must be array for TLSA")
	}
	out := make([]TLSARecord, 0, len(arr))
	for _, e := range arr {
		m, ok := e.(map[string]any)
		if !ok {
			return nil, errors.New("TLSA value must be object")
		}
		usage, ok1 := m["usage"].(float64)
		sel, ok2 := m["selector"].(float64)
		mt, ok3 := m["matching_type"].(float64)
		cert, ok4 := m["certificate"].(string)
		if !ok1 || !ok2 || !ok3 || !ok4 {
			return nil, errors.New("TLSA requires usage, selector, matching_type, certificate")
		}
		out = append(out, TLSARecord{Usage: uint8(usage), Selector: uint8(sel), MatchingType: uint8(mt), Certificate: cert})
	}
	return out, nil
}

func toURISlice(v any) ([]URIRecord, error) {
	arr, ok := v.([]any)
	if !ok {
		return nil, errors.New("values must be array for URI")
	}
	out := make([]URIRecord, 0, len(arr))
	for _, e := range arr {
		m, ok := e.(map[string]any)
		if !ok {
			return nil, errors.New("URI value must be object")
		}
		prio, ok1 := m["priority"].(float64)
		weight, ok2 := m["weight"].(float64)
		target, ok3 := m["target"].(string)
		if !ok1 || !ok2 || !ok3 {
			return nil, errors.New("URI requires priority, weight, target")
		}
		out = append(out, URIRecord{Priority: uint16(prio), Weight: uint16(weight), Target: target})
	}
	return out, nil
}

func toAFSDBSlice(v any) ([]AFSDBRecord, error) {
	arr, ok := v.([]any)
	if !ok {
		return nil, errors.New("values must be array for AFSDB")
	}
	out := make([]AFSDBRecord, 0, len(arr))
	for _, e := range arr {
		m, ok := e.(map[string]any)
		if !ok {
			return nil, errors.New("AFSDB value must be object")
		}
		sub, ok1 := m["subtype"].(float64)
		host, ok2 := m["hostname"].(string)
		if !ok1 || !ok2 {
			return nil, errors.New("AFSDB requires subtype and hostname")
		}
		out = append(out, AFSDBRecord{Subtype: uint16(sub), Hostname: host})
	}
	return out, nil
}

func toRPSlice(v any) ([]RPRecord, error) {
	arr, ok := v.([]any)
	if !ok {
		return nil, errors.New("values must be array for RP")
	}
	out := make([]RPRecord, 0, len(arr))
	for _, e := range arr {
		m, ok := e.(map[string]any)
		if !ok {
			return nil, errors.New("RP value must be object")
		}
		mbox, ok1 := m["mbox"].(string)
		txt, ok2 := m["txt"].(string)
		if !ok1 || !ok2 {
			return nil, errors.New("RP requires mbox and txt")
		}
		out = append(out, RPRecord{Mbox: mbox, Txt: txt})
	}
	return out, nil
}

func toHINFOSlice(v any) ([]HINFORecord, error) {
	arr, ok := v.([]any)
	if !ok {
		return nil, errors.New("values must be array for HINFO")
	}
	out := make([]HINFORecord, 0, len(arr))
	for _, e := range arr {
		m, ok := e.(map[string]any)
		if !ok {
			return nil, errors.New("HINFO value must be object")
		}
		cpu, ok1 := m["cpu"].(string)
		os_, ok2 := m["os"].(string)
		if !ok1 || !ok2 {
			return nil, errors.New("HINFO requires cpu and os")
		}
		out = append(out, HINFORecord{CPU: cpu, OS: os_})
	}
	return out, nil
}

func toMINFOSlice(v any) ([]MINFORecord, error) {
	arr, ok := v.([]any)
	if !ok {
		return nil, errors.New("values must be array for MINFO")
	}
	out := make([]MINFORecord, 0, len(arr))
	for _, e := range arr {
		m, ok := e.(map[string]any)
		if !ok {
			return nil, errors.New("MINFO value must be object")
		}
		rmail, ok1 := m["rmail"].(string)
		email, ok2 := m["email"].(string)
		if !ok1 || !ok2 {
			return nil, errors.New("MINFO requires rmail and email")
		}
		out = append(out, MINFORecord{RMail: rmail, Email: email})
	}
	return out, nil
}

func toDNSKEYSlice(v any) ([]DNSKEYRecord, error) {
	arr, ok := v.([]any)
	if !ok {
		return nil, errors.New("values must be array for DNSKEY")
	}
	out := make([]DNSKEYRecord, 0, len(arr))
	for _, e := range arr {
		m, ok := e.(map[string]any)
		if !ok {
			return nil, errors.New("DNSKEY value must be object")
		}
		flags, ok1 := m["flags"].(float64)
		proto, ok2 := m["protocol"].(float64)
		algo, ok3 := m["algorithm"].(float64)
		pk, ok4 := m["public_key"].(string)
		if !ok1 || !ok2 || !ok3 || !ok4 {
			return nil, errors.New("DNSKEY requires flags, protocol, algorithm, public_key")
		}
		out = append(out, DNSKEYRecord{Flags: uint16(flags), Protocol: uint8(proto), Algorithm: uint8(algo), PublicKey: pk})
	}
	return out, nil
}

func toDSSlice(v any) ([]DSRecord, error) {
	arr, ok := v.([]any)
	if !ok {
		return nil, errors.New("values must be array for DS")
	}
	out := make([]DSRecord, 0, len(arr))
	for _, e := range arr {
		m, ok := e.(map[string]any)
		if !ok {
			return nil, errors.New("DS value must be object")
		}
		kt, ok1 := m["key_tag"].(float64)
		algo, ok2 := m["algorithm"].(float64)
		dt, ok3 := m["digest_type"].(float64)
		digest, ok4 := m["digest"].(string)
		if !ok1 || !ok2 || !ok3 || !ok4 {
			return nil, errors.New("DS requires key_tag, algorithm, digest_type, digest")
		}
		out = append(out, DSRecord{KeyTag: uint16(kt), Algorithm: uint8(algo), DigestType: uint8(dt), Digest: digest})
	}
	return out, nil
}

func toRRSIGSlice(v any) ([]RRSIGRecord, error) {
	arr, ok := v.([]any)
	if !ok {
		return nil, errors.New("values must be array for RRSIG")
	}
	out := make([]RRSIGRecord, 0, len(arr))
	for _, e := range arr {
		m, ok := e.(map[string]any)
		if !ok {
			return nil, errors.New("RRSIG value must be object")
		}
		tc, _ := m["type_covered"].(float64)
		algo, _ := m["algorithm"].(float64)
		labels, _ := m["labels"].(float64)
		ottl, _ := m["orig_ttl"].(float64)
		exp, _ := m["expiration"].(float64)
		inc, _ := m["inception"].(float64)
		kt, _ := m["key_tag"].(float64)
		sn, _ := m["signer_name"].(string)
		sig, _ := m["signature"].(string)
		out = append(out, RRSIGRecord{TypeCovered: uint16(tc), Algorithm: uint8(algo), Labels: uint8(labels), OrigTTL: uint32(ottl), Expiration: uint32(exp), Inception: uint32(inc), KeyTag: uint16(kt), SignerName: sn, Signature: sig})
	}
	return out, nil
}

func toNSECSlice(v any) ([]NSECRecord, error) {
	arr, ok := v.([]any)
	if !ok {
		return nil, errors.New("values must be array for NSEC")
	}
	out := make([]NSECRecord, 0, len(arr))
	for _, e := range arr {
		m, ok := e.(map[string]any)
		if !ok {
			return nil, errors.New("NSEC value must be object")
		}
		nd, _ := m["next_domain"].(string)
		var tbm []string
		if arr2, ok := m["type_bit_map"].([]any); ok {
			for _, t := range arr2 {
				if s, ok := t.(string); ok {
					tbm = append(tbm, s)
				}
			}
		}
		out = append(out, NSECRecord{NextDomain: nd, TypeBitMap: tbm})
	}
	return out, nil
}

func toNSEC3Slice(v any) ([]NSEC3Record, error) {
	arr, ok := v.([]any)
	if !ok {
		return nil, errors.New("values must be array for NSEC3")
	}
	out := make([]NSEC3Record, 0, len(arr))
	for _, e := range arr {
		m, ok := e.(map[string]any)
		if !ok {
			return nil, errors.New("NSEC3 value must be object")
		}
		ha, _ := m["hash_algorithm"].(float64)
		flags, _ := m["flags"].(float64)
		iter, _ := m["iterations"].(float64)
		salt, _ := m["salt"].(string)
		nh, _ := m["next_hash"].(string)
		var tbm []string
		if arr2, ok := m["type_bit_map"].([]any); ok {
			for _, t := range arr2 {
				if s, ok := t.(string); ok {
					tbm = append(tbm, s)
				}
			}
		}
		out = append(out, NSEC3Record{HashAlgorithm: uint8(ha), Flags: uint8(flags), Iterations: uint16(iter), Salt: salt, NextHash: nh, TypeBitMap: tbm})
	}
	return out, nil
}
