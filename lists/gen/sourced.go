package main

import (
	"bufio"
	"fmt"
	"html"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// A sourced string is a line of a file of lists/sources: a string of a list, a tab, and
// where the string can be read. That is the address of a page (https://…), or the name of
// something the address cannot give, such as a manual page of an operating system.
type sourced struct{ text, where string }

// readSourced reads one file of lists/sources.
func readSourced(file string) ([]sourced, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }() // read, not written
	var rows []sourced
	seen := map[string]bool{}
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		text, where, ok := strings.Cut(sc.Text(), "\t")
		switch {
		case !ok || text == "" || where == "" || strings.Contains(where, "\t"):
			return nil, fmt.Errorf("%s line %d: not a string, a tab and where it is from", file, n)
		case text != strings.TrimSpace(text) || where != strings.TrimSpace(where):
			return nil, fmt.Errorf("%s line %d: white space at an end", file, n)
		case seen[text]:
			return nil, fmt.Errorf("%s line %d: %q is there twice", file, n, text)
		}
		seen[text] = true
		rows = append(rows, sourced{text, where})
	}
	return rows, sc.Err()
}

// verify fetches every page that the files of a directory name and writes, for each
// string its page does not hold, a line to w. A page holds a string when its text does,
// or, for a string of several words (a command with its options), when it holds each
// word on its own; letters match in either case, as the names of Windows do. Strings whose source is
// not an address are counted and not checked. The error says how many strings failed.
func verify(dir string, client *http.Client, w io.Writer) error {
	files, err := filepath.Glob(filepath.Join(dir, "*.tsv"))
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return fmt.Errorf("no files of sources in %s", dir)
	}
	pages := map[string]string{} // address -> its text, in lower case
	checked, unchecked, missing := 0, 0, 0
	for _, file := range files {
		rows, err := readSourced(file)
		if err != nil {
			return err
		}
		for _, r := range rows {
			if !strings.HasPrefix(r.where, "https://") && !strings.HasPrefix(r.where, "http://") {
				unchecked++
				continue
			}
			text, ok := pages[r.where]
			if !ok {
				if text, err = fetch(client, r.where); err != nil {
					return err
				}
				pages[r.where] = text
			}
			checked++
			if !holds(text, r.text) {
				missing++
				fmt.Fprintf(w, "%s: %q is not on %s\n", filepath.Base(file), r.text, r.where)
			}
		}
	}
	fmt.Fprintf(w, "%d strings checked on %d pages, %d not there; %d with a source that is not an address\n", checked, len(pages), missing, unchecked)
	if missing > 0 {
		return fmt.Errorf("%d strings are not on their pages", missing)
	}
	return nil
}

// holds reports whether the text of a page, in lower case, holds a string, or each word
// of a string of several words. A word is held where it is not part of a longer one:
// "-enc" is not held by "-encodedcommand".
func holds(page, s string) bool {
	s = strings.ToLower(s)
	if strings.Contains(page, s) {
		return true
	}
	words := strings.Fields(s)
	if len(words) < 2 {
		return false
	}
	for _, word := range words {
		if !holdsWord(page, word) {
			return false
		}
	}
	return true
}

func holdsWord(page, word string) bool {
	for from := 0; ; {
		i := strings.Index(page[from:], word)
		if i < 0 {
			return false
		}
		start, end := from+i, from+i+len(word)
		before := start == 0 || !alnum(word[0]) || !alnum(page[start-1])
		after := end == len(page) || !alnum(word[len(word)-1]) || !alnum(page[end])
		if before && after {
			return true
		}
		from = start + 1
	}
}

func alnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
}

func fetch(client *http.Client, address string) (string, error) {
	req, err := http.NewRequest(http.MethodGet, address, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "cerebro-lists-gen")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }() // read, not written
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s: %s", address, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return "", fmt.Errorf("%s: %w", address, err)
	}
	return pageText(string(body)), nil
}

var (
	notText = regexp.MustCompile(`(?is)<script.*?</script>|<style.*?</style>|<!--.*?-->`)
	block   = regexp.MustCompile(`(?i)</?(?:p|br|li|ul|ol|dl|dt|dd|td|th|tr|table|thead|tbody|div|section|pre|blockquote|h[1-6])\b[^>]*>`)
	tag     = regexp.MustCompile(`(?s)<[^>]*>`)
	spaces  = regexp.MustCompile(`[\s\x{a0}\x{200b}]+`)
)

// pageText returns the text of a page in lower case: without scripts, styles and tags,
// with character references read (&amp;, &#92;) and each run of white space one space.
// The tags that end a line or a cell (<li>, <td>, <p>) leave a space, so that the items
// of a list do not run together; the tags inside a line (<code>, <b>) leave nothing.
// A page that is not HTML is its own text.
func pageText(body string) string {
	body = notText.ReplaceAllString(body, " ")
	body = block.ReplaceAllString(body, " ")
	body = tag.ReplaceAllString(body, "")
	return strings.ToLower(spaces.ReplaceAllString(html.UnescapeString(body), " "))
}
