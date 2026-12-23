package trail

// Levels of a finding, worst last.
const (
	Info = "info"
	Warn = "warn"
	Bad  = "bad"
)

// Rank orders levels; an unknown one is 0.
func Rank(level string) int {
	switch level {
	case Info:
		return 1
	case Warn:
		return 2
	case Bad:
		return 3
	}
	return 0
}

// Check describes one kind of finding.
type Check struct {
	Code  string `json:"code"`
	Level string `json:"level"`
	Title string `json:"title"`
	Why   string `json:"why"`
	Fix   string `json:"fix"`
	// Policy says the check needs a policy.
	Policy bool `json:"policy"`
}

// Checks is every finding relaytrace can raise, worst first.
var Checks = []Check{
	{"forged-hop", Bad, "Line that claims to be from our relay",
		"Below the point where the message entered the site, a Received line names one of the site's own relays, and the host that passed the message on is not one of them. Senders of junk add such lines to look like inside mail.",
		"Treat the message as hostile. Trust only the lines above the point where your own relay took it in.", true},
	{"spoofed-domain", Bad, "Our domain, sent from outside",
		"The From address is in one of the site's domains, but the message came in from an address outside its networks, nobody logged in and no relay of the site recorded a DMARC pass.",
		"Publish a DMARC policy of quarantine or reject and refuse such mail at the edge. If the sender is a service you use, sign its mail with DKIM.", true},
	{"mail-loop", Bad, "Mail going round in circles",
		"The message came back to the same relay at least twice. Two servers that each think the other is in charge pass mail around until one gives up, and every message to that address does the same.",
		"Check forwarding rules, aliases and the MX and relay settings of the hosts that repeat.", false},
	{"slow-relay", Warn, "Relay that holds mail",
		"At least one message in five waited longer than the policy allows at this relay before the next one took it. Its queue is stuck: a slow filter, a full disk, or a next hop that defers.",
		"Look at the relay's queue and its log for the reason given for deferring.", false},
	{"slow-leg", Warn, "Slow hop",
		"Some messages took longer than the policy allows between two relays. Greylisting, a busy next hop and retry timers all look like this.",
		"Compare the times with the sending relay's log. If the receiver greylists, let known senders pass.", false},
	{"slow-message", Warn, "Message that took too long",
		"From the first relay to the last, the message took longer than the policy allows, after correcting for clocks that are off.",
		"Open the message to see which hop the time was lost on.", false},
	{"clock-off", Warn, "Relay with a wrong clock",
		"Messages leave this relay before they arrive, or arrive before they were sent, always by about the same amount. Its delays are corrected here, but its logs cannot be compared with anyone else's.",
		"Run NTP on the relay, or tell whoever does.", false},
	{"out-of-order", Warn, "Times that run backwards",
		"One hop is stamped earlier than the hop before it by more than the policy allows, and other mail through the same relays shows no such offset. A line written by hand often gives itself away like this.",
		"Read the line with care; if the message is suspicious for other reasons, take it as forged.", false},
	{"cleartext-leg", Warn, "Mail sent in the clear",
		"The message crossed a public network without TLS, so anyone on the path could read or change it.",
		"Turn on STARTTLS on both ends. MTA-STS or DANE make it mandatory. If the peer cannot, list it with a cleartext line.", false},
	{"weak-tls", Warn, "Old TLS version",
		"The hop used a TLS version older than the policy asks for. TLS 1.0 and 1.1 are retired and SSL 3 is broken.",
		"Upgrade the older end and turn the old versions off.", false},
	{"too-many-hops", Warn, "Too many hops",
		"The message passed more servers than the policy allows. Most servers refuse mail after 25 to 100 hops, so one more forward may lose it.",
		"Shorten the forwarding chain.", false},
	{"date-off", Warn, "Date far from the first hop",
		"The Date the sender wrote is more than an hour ahead of the first relay's clock, or more than a day behind it. The device has a wrong clock, the mail sat in a queue, or the date was made up to sort it on top.",
		"Set the sending device's clock, or look at what held the message before the first relay.", false},
	{"bad-received", Warn, "Received line that cannot be read",
		"A Received line has no date that can be read. No standard server writes one like that.",
		"Look at the raw line in the message's detail.", false},
	{"no-reverse-name", Info, "Sender without a reverse name",
		"The receiving relay found no name for the address the message came from. Proper mail servers have one; many receivers refuse mail without it.",
		"If the address is yours, publish a PTR record that matches the name the server gives itself.", false},
	{"chain-gap", Info, "Hops that do not join up",
		"The server that wrote one line and the server the next line says it got the message from have nothing in common. A relay behind another name looks like this, and so does an added line.",
		"Check whether the two names belong to one operator.", false},
	{"no-received", Info, "Message without a Received line",
		"No server has stamped the message: a draft, a copy in the sent folder, or an export that dropped the lines.",
		"Export the message again with its full headers.", false},
}

// CheckFor returns the check with the given code; one that is not known
// has no Why.
func CheckFor(code string) Check {
	for _, c := range Checks {
		if c.Code == code {
			return c
		}
	}
	return Check{Code: code, Level: Warn, Title: code}
}
