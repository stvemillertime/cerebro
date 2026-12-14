package transform

// Base64 alphabets that public reports give for malware families. They resolve by name
// (base64(alphabet=lowzero)) and no set uses them: nothing else here is the data of one
// family. Every entry was checked, character for character, against the report it cites.

// familyAlphabets are the base64 alphabets of malware families, appended to the table of
// named alphabets.
var familyAlphabets = []Alphabet{
	{Name: "siesta", Family: "Siesta campaign backdoor (APT1)", Chars: "oWXYZabcdefghijkl123456789ABCDEFGHIJKL+/MNOPQRSTUVmn0pqrstuvwxyz",
		Desc: "Commands from the C2 server and the reverse-shell output sent back.",
		Ref:  "https://web.archive.org/web/20150402043759/https://www.fireeye.com/blog/threat-research/2014/03/a-detailed-examination-of-the-siesta-campaign.html"},
	{Name: "seinup", Family: "Trojan.APT.Seinup", Chars: "URPBnCF1GuJwH2vbkLN6OQ/5S9TVxXKZaMc8defgiWjmo7pqrAstyz0D+El3I4hY",
		Desc: "The host name, run type and IP address in the callback URL.",
		Ref:  "https://web.archive.org/web/20150121191115/https://www.fireeye.com/blog/threat-research/2013/06/trojan-apt-seinup-hitting-asean.html"},
	{Name: "roadsweep", Family: "ROADSWEEP and CHIMNEYSWEEP", Chars: "wxyz0123456789.-JKLMNOPghijklmnopqrstuvQRSTUVWXYZabcdefABCDEFGHI",
		Desc: "The recovery key in the ROADSWEEP ransom note, and CHIMNEYSWEEP's data on its Telegram channel.", Ref: refRoadsweep},
	{Name: "lowzero", Family: "LOWZERO (TA413)", Chars: "Vhw4W3uB5OcY8qrp21NxbHs7ynSJFoPTEdAUtv9QagIDl6MR0KZkmjfeiCzGXL+/",
		Desc: "The C2 field of the configuration, which is then inverted byte by byte, and C2 traffic under AES.",
		Ref:  "https://www.recordedfuture.com/research/chinese-state-sponsored-group-ta413-adopts-new-capabilities-in-pursuit-of-tibetan-targets"},
	{Name: "darkgate", Family: "DarkGate", Chars: "zLAxuU0kQKf3sWE7ePRO2imyg9GSpVoYC6rhlX48ZHnvjJDBNFtMd1I5acwbqT+=",
		Desc: "The configuration and the C2 domains, through version 5; later versions shuffle the alphabet for each victim.",
		Ref:  "https://threatlabs.netskope.com/blog/2023/11/new-darkgate-variant-uses-a-new-loading-approach"},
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

const refRoadsweep = "https://cloud.google.com/blog/topics/threat-intelligence/likely-iranian-threat-actor-conducts-politically-motivated-disruptive-activity-against"
