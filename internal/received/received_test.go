package received

import (
	"net/netip"
	"testing"
	"time"
)

func TestServers(t *testing.T) {
	at := time.Date(2026, 12, 1, 9, 0, 5, 0, time.UTC)
	ip := netip.MustParseAddr
	cases := []struct {
		name, in string
		want     Line
	}{
		{"postfix tls", "from mail.example.net (mail.example.net [192.0.2.10]) (using TLSv1.3 with cipher TLS_AES_256_GCM_SHA384 (256/256 bits) key-exchange X25519) (No client certificate requested) by mx1.example.com (Postfix) with ESMTPS id 4Abc for <Sales@example.com>; Tue,  1 Dec 2026 11:00:05 +0200 (EET)",
			Line{Helo: "mail.example.net", RDNS: "mail.example.net", IP: ip("192.0.2.10"), By: "mx1.example.com", With: "ESMTPS", TLS: "1.3", Encrypted: true, ID: "4Abc", For: "sales@example.com", Time: at}},
		{"postfix unknown", "from friend (unknown [203.0.113.66]) by mx1.example.com (Postfix) with SMTP id 9; Tue, 1 Dec 2026 09:00:05 +0000",
			Line{Helo: "friend", NoRDNS: true, IP: ip("203.0.113.66"), By: "mx1.example.com", With: "SMTP", ID: "9", Time: at}},
		{"postfix local", "by web.example.com (Postfix, from userid 33) id 77; Tue, 1 Dec 2026 09:00:05 +0000",
			Line{By: "web.example.com", ID: "77", Time: at}},
		{"exim", "from out.example.org ([198.51.100.7] helo=OUT.example.org) by mx.example.net with esmtps (TLS1.2) tls TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 (Exim 4.96) (envelope-from <a@example.org>) id 1abc for b@example.net; Tue, 01 Dec 2026 09:00:05 +0000",
			Line{Helo: "out.example.org", RDNS: "out.example.org", IP: ip("198.51.100.7"), By: "mx.example.net", With: "esmtps", TLS: "1.2", Encrypted: true, ID: "1abc", For: "b@example.net", Time: at}},
		{"exim no name", "from [198.51.100.7] (helo=pc) by mx.example.net with esmtpsa (Exim 4.96) id 1; Tue, 01 Dec 2026 09:00:05 +0000",
			Line{Helo: "pc", IP: ip("198.51.100.7"), By: "mx.example.net", With: "esmtpsa", Encrypted: true, Auth: true, ID: "1", Time: at}},
		{"gmail", "from mail.example.net (mail.example.net. [192.0.2.10]) by mx.big.example with ESMTPS id a1-b2 for <x@big.example> (version=TLS1_3 cipher=TLS_AES_128_GCM_SHA256 bits=128/128); Tue, 01 Dec 2026 01:00:05 -0800 (PST)",
			Line{Helo: "mail.example.net", RDNS: "mail.example.net", IP: ip("192.0.2.10"), By: "mx.big.example", With: "ESMTPS", TLS: "1.3", Encrypted: true, ID: "a1-b2", For: "x@big.example", Time: at}},
		{"gmail inner", "by 2001:db8:a05:6402::1 with SMTP id x9; Tue, 01 Dec 2026 01:00:05 -0800 (PST)",
			Line{By: "2001:db8:a05:6402::1", With: "SMTP", ID: "x9", Time: at}},
		{"exchange", "from AM0.eur.cloud.example (2001:db8:10::15) by DB8.eur.cloud.example (2001:db8:10::9) with Microsoft SMTP Server (version=TLS1_2, cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.8114.15; Tue, 1 Dec 2026 09:00:05 +0000",
			Line{Helo: "am0.eur.cloud.example", IP: ip("2001:db8:10::15"), By: "db8.eur.cloud.example", With: "Microsoft SMTP Server", TLS: "1.2", Encrypted: true, ID: "15.20.8114.15", Time: at}},
		{"sendmail", "from relay.example.org (host7.example.org [198.51.100.7] (may be forged)) by old.example.net (8.14.7/8.14.7) with ESMTP id wB1; Tue, 1 Dec 2026 09:00:05 GMT",
			Line{Helo: "relay.example.org", RDNS: "host7.example.org", IP: ip("198.51.100.7"), By: "old.example.net", With: "ESMTP", ID: "wB1", Time: at}},
		{"qmail", "(qmail 2917 invoked by uid 89); 1 Dec 2026 09:00:05 -0000", Line{Time: at}},
		{"ipv6 tag", "from [IPv6:2001:db8::7] (unknown [IPv6:2001:db8::7]) by mx1.example.com with ESMTPSA id 3; Tue, 1 Dec 2026 09:00:05 +0000",
			Line{Helo: "[IPv6:2001:db8::7]", NoRDNS: true, IP: ip("2001:db8::7"), By: "mx1.example.com", With: "ESMTPSA", Encrypted: true, Auth: true, ID: "3", Time: at}},
		{"old tls", "from fax (fax.example.net [192.0.2.44]) (using TLSv1 with cipher AES128-SHA (128/128 bits)) by mx1.example.com with ESMTPS id 3; Tue, 1 Dec 2026 09:00:05 +0000",
			Line{Helo: "fax", RDNS: "fax.example.net", IP: ip("192.0.2.44"), By: "mx1.example.com", With: "ESMTPS", TLS: "1.0", Encrypted: true, ID: "3", Time: at}},
		{"ssl3", "from a by b (SSLv3) with SMTP; Tue, 1 Dec 2026 09:00:05 +0000",
			Line{Helo: "a", By: "b", With: "SMTP", TLS: "ssl3", Encrypted: true, Time: at}},
	}
	for _, c := range cases {
		if got := Parse(c.in); got != c.want {
			t.Errorf("%s:\n got %+v\nwant %+v", c.name, got, c.want)
		}
	}
}

func TestBroken(t *testing.T) {
	for _, s := range []string{"", ";", "(", "from", "from by", "from (((", `"open`, "by x with", "a;b;c", "from [ by ]", `(\`, `"\`} {
		if l := Parse(s); !l.Unreadable() {
			t.Errorf("%q: %+v", s, l)
		}
	}
	l := Parse("from a (b.example [192.0.2.1]) by c; not a date")
	if !l.Unreadable() || l.By != "c" || l.RDNS != "b.example" {
		t.Fatalf("%+v", l)
	}
	// A host named like a clause word is still a host.
	if l := Parse("from with by id with SMTP id 5; Tue, 1 Dec 2026 09:00:05 +0000"); l.Helo != "with" || l.By != "id" || l.ID != "5" {
		t.Fatalf("%+v", l)
	}
}

func TestMail(t *testing.T) {
	for with, want := range map[string]bool{"ESMTPS": true, "esmtp": true, "LMTP": true, "Microsoft SMTP Server": true, "HTTP": false, "MAPI": false, "": false, "local": false} {
		if got := (Line{With: with}).Mail(); got != want {
			t.Errorf("%q: %v", with, got)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add("from a (b [192.0.2.1]) by c with ESMTPS id d for <e@f>; Tue, 1 Dec 2026 09:00:05 +0000")
	f.Add("from a (helo=b) (((x) by")
	f.Fuzz(func(_ *testing.T, s string) { Parse(s) })
}
