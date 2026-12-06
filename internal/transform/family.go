package transform

// Family transforms: string and traffic encodings that a public report gives for one
// malware family, with the code of the report as the definition. They are opt-in: only
// the families set uses them.

const (
	refBloodAlchemy       = "https://www.elastic.co/security-labs/disclosing-the-bloodalchemy-backdoor"
	refBloodAlchemyItochu = "https://blog-en.itochuci.co.jp/entry/2024/05/23/090000"
	refLazarusLexfo       = "https://blog.lexfo.fr/ressources/Lexfo-WhitePaper-The_Lazarus_Constellation.pdf"
)

func init() {
	register(
		&Transform{ID: "bloodalchemy", Family: "family", Kind: Bytes, Label: "BLOODALCHEMY string entry", Align: AlignStart, CaseSensitive: true,
			Refs: []string{refBloodAlchemy, refBloodAlchemyItochu},
			Desc: "An entry of the encrypted string blob of the BLOODALCHEMY backdoor, as Elastic Security Labs describes it: one key byte, then the string. " +
				"Each byte is XORed with the key, and after byte i the key is rotated left by (i mod 5)+1 bits and added to itself (mod 256). The key differs from string to string, so a range gives one pattern per key.",
			Limits: "Matches only when the string starts an entry: the key byte is part of the pattern and the key moves with the position. The entry may go on after the string. " +
				"In the configuration blob a length byte comes before the key byte (ITOCHU Cyber & Intelligence); the pattern still matches there.",
			Params: []ParamSpec{{Name: "k", Type: "range", Desc: "Key byte or range of key bytes, 1-255", Required: true, Bounded: true, Min: 1, Max: 255}},
			// The entries and their plain text are in figure 12 of the ITOCHU report.
			Examples: []Example{
				{"bloodalchemy(0x9b)", "%AppData%", raw("9bbe936d75119e8a98ed")},
				{"bloodalchemy(0x7f)", "%AUTOPATH%", raw("7f5a3c27511aafbfad8071")},
				{"bloodalchemy(0x94)", `%LocalAppData%\Programs`, raw("94b1f1dc333493bf89b810bfef68743a62e49f109caa0f98")},
				{"bloodalchemy(0x60)", "%ProgramFiles%", raw("604570d2ca988c9a87073c939b8aed")},
			},
			Apply: func(in []byte, p Params) ([]Variant, error) {
				var out []Variant
				for _, k := range p.Expand("k") {
					key, b := byte(k.V), make([]byte, len(in)+1)
					b[0] = key
					for i, c := range in {
						b[i+1] = c ^ key
						key += key<<(i%5+1) | key>>(7-i%5)
					}
					out = append(out, Variant{Bytes: b, Name: k.Name})
				}
				return out, nil
			}},
		&Transform{ID: "sqcsvc", Family: "family", Kind: Bytes, Label: "Lazarus SQCSVC traffic", CaseSensitive: true, Refs: []string{refLazarusLexfo},
			Desc: "The byte encoding of the C2 traffic of the Lazarus SQCSVC backdoor (sqcsvc.dll), from Lexfo's \"The Lazarus Constellation\", page 23: every byte goes through 20 rounds of XOR with k and subtract k, " +
				"for k = i mod 256 with i from 1870 to 5423 in steps of 187. There is no key and no dependence on position: it is a fixed substitution of bytes, in one pattern.",
			Limits: "Matches at any offset of the encoded data. This is the routine found in the payload; the function Lexfo publishes to decrypt captured traffic is its inverse, so this is the form on the wire. " +
				"The traffic runs inside a fake TLS session on port 443, so look for it in captures and memory, not in the file.",
			// Computed with the routine as Lexfo prints it; Lexfo's decryption function turns it back (TestFamilyTransforms).
			Examples: []Example{{"sqcsvc", "cmd.exe", raw("eb7d7cfea5e8a5")}},
			Apply: func(in []byte, _ Params) ([]Variant, error) {
				return one(mapBytes(in, func(b byte) byte {
					for i := 1870; i < 5610; i += 187 {
						k := byte(i % 256)
						b = (k ^ b) - k
					}
					return b
				}))
			}},
	)
}
