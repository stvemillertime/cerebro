package transform

// Family data: alphabets and keys that public reports give for malware families. It is
// opt-in. The alphabets resolve by name and are used only by the families set; the keys
// are the key set families, which is part of no other key set. Every entry was checked,
// character for character, against the report it cites.

// familyAlphabets are the base64 alphabets of malware families, appended to the table of
// named alphabets.
var familyAlphabets = []Alphabet{
	{Name: "siesta", Family: "Siesta campaign backdoor (APT1)", Chars: "oWXYZabcdefghijkl123456789ABCDEFGHIJKL+/MNOPQRSTUVmn0pqrstuvwxyz",
		Desc: "Commands from the C2 server and the reverse-shell output sent back.",
		Ref:  "https://web.archive.org/web/20150815092932/http://www.fireeye.com/blog/threat-research/2014/03/a-detailed-examination-of-the-siesta-campaign.html"},
	{Name: "seinup", Family: "Trojan.APT.Seinup", Chars: "URPBnCF1GuJwH2vbkLN6OQ/5S9TVxXKZaMc8defgiWjmo7pqrAstyz0D+El3I4hY",
		Desc: "The host name, run type and IP address in the callback URL.",
		Ref:  "https://web.archive.org/web/20150121191113/http://www.fireeye.com/blog/technical/malware-research/2013/06/trojan-apt-seinup-hitting-asean.html"},
	{Name: "roadsweep", Family: "ROADSWEEP and CHIMNEYSWEEP", Chars: "wxyz0123456789.-JKLMNOPghijklmnopqrstuvQRSTUVWXYZabcdefABCDEFGHI",
		Desc: "The recovery key in the ROADSWEEP ransom note, and CHIMNEYSWEEP's data on its Telegram channel.", Ref: refRoadsweep},
	{Name: "lowzero", Family: "LOWZERO (TA413)", Chars: "Vhw4W3uB5OcY8qrp21NxbHs7ynSJFoPTEdAUtv9QagIDl6MR0KZkmjfeiCzGXL+/",
		Desc: "The C2 field of the configuration, which is then inverted byte by byte, and C2 traffic under AES.",
		Ref:  "https://www.recordedfuture.com/research/chinese-state-sponsored-group-ta413-adopts-new-capabilities-in-pursuit-of-tibetan-targets"},
	{Name: "darkgate", Family: "DarkGate", Chars: "zLAxuU0kQKf3sWE7ePRO2imyg9GSpVoYC6rhlX48ZHnvjJDBNFtMd1I5acwbqT+=",
		Desc: "The configuration and the C2 domains, through version 5; later versions shuffle the alphabet for each victim.",
		Ref:  "https://www.netskope.com/blog/new-darkgate-variant-uses-a-new-loading-approach"},
	{Name: "darkgate46", Family: "DarkGate 4.6", Chars: "GYsyiN0PCntRw8TM7ZIcjWH5xp=+hFd91Dfzu6aE3v2AoXgVUKlme4qbkrJOBSLQ",
		Desc: "General-purpose strings of version 4.6.",
		Ref:  "https://www.trellix.com/blogs/research/the-continued-evolution-of-the-darkgate-malware-as-a-service/"},
	{Name: "astarion", Family: "AstarionRAT loader", Chars: "ZXEFGHIlbcJKLMABCDNOPTUVWzyxajk345defghYimnQRSopqrstuvw0126789+/",
		Desc: "The shellcode inside the Lua stage, once the Lua file itself is decrypted.",
		Ref:  "https://www.huntress.com/blog/clickfix-matanbuchus-astarionrat-analysis"},
	{Name: "bs2005", Family: "BS2005 and Ketrican (Ke3chang)", Chars: upper + lower + digits + "*/",
		Desc: "Data sent to the C2 server: standard base64 in which every + is replaced with *, over data encrypted first (in one sample with addxorinc(0x27)).",
		Ref:  "https://web-assets.esetstatic.com/wls/2019/07/ESET_Okrum_and_Ketrican.pdf"},
}

const (
	refNeusploit    = "https://www.zscaler.com/blogs/security-research/apt28-leverages-cve-2026-21509-operation-neusploit"
	refIcefog       = "https://media.kasperskycontenthub.com/wp-content/uploads/sites/43/2018/03/20133739/icefog.pdf"
	refSpacePirates = "https://www.ptsecurity.com/ww-en/analytics/pt-esc-threat-intelligence/space-pirates-tools-and-connections/"
	refKimsukyTools = "https://securelist.com/kimsuky-appleseed-pebbledash-campaigns/119785/"
	refRoadsweep    = "https://cloud.google.com/blog/topics/threat-intelligence/likely-iranian-threat-actor-conducts-politically-motivated-disruptive-activity-against"
)

// FamilyKeys is the key set families. A key is here only when its report prints it in
// full, says which cipher it is for, and applies that cipher to the plain data itself: a
// key whose data is compressed or encrypted again first cannot give a pattern.
var FamilyKeys = []FamilyKey{
	// RC4.
	{"raccoon", "edinayarossiya", "Raccoon Stealer v2: strings, stored as base64 of the RC4 output", "https://www.zscaler.com/blogs/security-research/raccoon-stealer-v2-latest-generation-raccoon-family", "rc4"},
	{"pebbledash", "hex:79e10a5d877d9ff75d122e1165ace325", "PEBBLEDASH (HIDDEN COBRA): C2 traffic after the fake TLS handshake", "https://www.cisa.gov/news-events/analysis-reports/ar20-133c", "rc4"},
	{"memload", "#RsfsetraW#@EsfesgsgAJOPj4eml;", "Kimsuky MemLoad: the payload it downloads", refKimsukyTools, "rc4"},
	{"kimsukyc2", "fwr3errsettwererfs", "Kimsuky PebbleDash-based tools: server responses, base64 of the RC4 output", refKimsukyTools, "rc4"},
	{"quarterrig", "kusfhuh7874358768HGBJBHeyg3787ycbh", "QUARTERRIG (APT29): C2 requests, base64 of the RC4 output", "https://www.gov.pl/attachment/6f51bb1a-3ad2-461c-a16d-408915a56f77", "rc4"},
	{"mykload", "GoogleMailData", "MyKLoadClient (Space Pirates): the configuration and the library the launcher loads", refSpacePirates, "rc4"},
	{"tdilocker", "TDILocker", "MyKLoadClient launcher (Space Pirates): the configuration in its resources", refSpacePirates, "rc4"},
	{"canonstager", "eQkiwoiuDsvIPsmd", "CanonStager (UNC6384): the PlugX payload file cnmplog.dat", "https://arcticwolf.com/resources/blog/unc6384-weaponizes-zdi-can-25373-vulnerability-to-deploy-plugx/", "rc4"},
	{"canonstager2", "mqHKVbHWWAJwrLXD", "CANONSTAGER (UNC6384): the SOGU.SEC payload file cnmplog.dat", "https://cloud.google.com/blog/topics/threat-intelligence/prc-nexus-espionage-targets-diplomats", "rc4"},
	{"lazarusswf", "littleEndian", "Lazarus watering-hole SWF: the embedded exploit files", "https://baesystemsai.blogspot.com/2017/02/lazarus-false-flag-malware.html", "rc4"},
	{"roadsweeprc4", "hex:8ce4b16b22b58894aa86c421e8759df3", "ROADSWEEP and CHIMNEYSWEEP: the names of the API functions they resolve", refRoadsweep, "rc4"},

	// Repeating XOR.
	{"grunt", "EIZ4EG2K8R", "APT28 Covenant Grunt (Operation Neusploit): strings, XORed and then base64-encoded", refNeusploit, "xorkey"},
	{"icefog", "*&~^%@0hh8979", "Icefog and Macfog: files and C2 data, converted to wide characters first on Windows", refIcefog, "xorkey"},
	{"icefog2", "&*^*@~^%9?i0h", "Icefog: C2 data of one variant", refIcefog, "xorkey"},
	{"applejeus", "Moz&Wie;#t/6T!2y", "AppleJeus updater (Lazarus): the system information it uploads", "https://securelist.com/operation-applejeus/87553/", "xorkey"},
	{"zohomurk", "qwuieyoquihwidgqiuwhediqwieqw", "ZOHOMURK (Mustang Panda): command files, and the victim identifier before it is hex-encoded", "https://www.acronis.com/en/tru/posts/mustang-panda-targets-indias-government-and-energy-sectors/", "xorkey"},
	{"crazy", "CRAZY", "Lotus Blossom loaders of the Chrysalis campaign: the Cobalt Strike beacon configuration", "https://www.rapid7.com/blog/post/tr-chrysalis-backdoor-dive-into-lotus-blossoms-toolkit/", "xorkey"},
	{"phantompulse", "hex:f77c8e40dfc17be5e74d8679d5b35341", "PhantomPulse RAT: fallback C2 URL, mutex and file names", "https://www.elastic.co/security-labs/blockchain-c2-phantompulse-rat-sinkhole", "xorkey"},
	{"rtlshare64", "4af233f4740c2fde7fc95ed3a834d7b1", "RtlShare dropper (Space Pirates), x64: the embedded library, LZ4-compressed under the XOR", refSpacePirates, "xorkey"},
	{"rtlshare86", "3ad6faf2d7b714137de31efef137775b", "RtlShare dropper (Space Pirates), x86: the embedded library, LZ4-compressed under the XOR", refSpacePirates, "xorkey"},
	{"claimloader", "hex:01020304", "ClaimLoader (Mustang Panda): strings", "https://0x0d4y.blog/mustang-panda-employ-publoader-through-claimloader-yes-another-dll-side-loading-technique-delivery-via-phishing/", "xorkey"},
	{"pinhole", "hex:1f3b3927", "FTP-banner dead-drop RAT (E4del / PINHOLE): the loader its stub decrypts", "https://socradar.io/blog/ftp-banners-new-dead-drop-resolver-rats/", "xorkey"},
	{"antino", "hex:abcd", "Antino (UAT-11587): the JSON configuration in the .cfg section", "https://blog.talosintelligence.com/china-nexus-uat-11587-targets-government-and-policy-organizations-across-asia-with-antino-backdoor/", "xorkey"},
	{"careto", "hex:7f10", "Careto (The Mask), OS X SBD backdoor: strings", "https://media.kasperskycontenthub.com/wp-content/uploads/sites/43/2018/03/20133638/unveilingthemask_v1.0.pdf", "xorkey"},
	{"blindeagle", "hex:881e", "Blind Eagle hold.vbs: the script layer, hex text of the XORed bytes", "https://www.levelblue.com/blogs/spiderlabs-blog/still-circling-blind-eagles-toolkit-keeps-evolving", "xorkey"},
}
