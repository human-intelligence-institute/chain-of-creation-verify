//go:build !js

package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/human-intelligence-institute/chain-of-creation-verify/pkg/leaf"
)

const (
	webDir     = "../../web"
	fixtureDir = "../../pkg/cocverify/testdata"
)

// marker is markup that must reach the page as text. If any value is written as
// HTML instead, an element with this id exists in the results.
const marker = `<b id="injected">value</b>`

var inlineScript = regexp.MustCompile(`(?s)<script>(.*?)</script>`)

// TestPagePolicyMatchesScript keeps the page's Content-Security-Policy in step
// with its inline script. A stale hash would stop the page from working at all.
func TestPagePolicyMatchesScript(t *testing.T) {
	page := readFile(t, filepath.Join(webDir, "index.html"))
	scripts := inlineScript.FindAllSubmatch(page, -1)
	if len(scripts) != 1 {
		t.Fatalf("found %d inline scripts, want 1", len(scripts))
	}
	sum := sha256.Sum256(scripts[0][1])
	want := "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"

	policy := regexp.MustCompile(`http-equiv="Content-Security-Policy" content="([^"]*)"`).FindSubmatch(page)
	if policy == nil {
		t.Fatal("the page has no Content-Security-Policy")
	}
	var scriptSrc string
	for _, d := range strings.Split(string(policy[1]), ";") {
		if d = strings.TrimSpace(d); strings.HasPrefix(d, "script-src ") {
			scriptSrc = d
		}
	}
	if !strings.Contains(scriptSrc, want) {
		t.Errorf("script-src is %q; the inline script needs %s", scriptSrc, want)
	}
	for _, loose := range []string{"'unsafe-inline'", "'unsafe-eval'", "*", "https:"} {
		if strings.Contains(scriptSrc, loose) {
			t.Errorf("script-src must not allow %s", loose)
		}
	}
}

// TestPageWritesMarkupInOnePlace: show() is the only place that may assign HTML,
// because it accepts only escaped markup.
func TestPageWritesMarkupInOnePlace(t *testing.T) {
	script := inlineScript.FindSubmatch(readFile(t, filepath.Join(webDir, "index.html")))[1]
	sinks := regexp.MustCompile(`innerHTML|outerHTML|insertAdjacentHTML|document\.write|createContextualFragment`).FindAll(script, -1)
	if len(sinks) != 1 || !bytes.Contains(script, []byte("output.innerHTML = markup.s;")) {
		t.Errorf("found HTML writes %q, want only the one in show()", sinks)
	}
}

type pageFile struct {
	Name string `json:"name"`
	Data []byte `json:"data"`
}

// scenario is one run of the page: open it with a receipt, set inputs, optionally
// replace verifier functions with fixed answers, then press Verify.
type scenario struct {
	Name    string            `json:"name"`
	Receipt map[string]any    `json:"receipt"`
	Inputs  map[string]string `json:"inputs,omitempty"`
	File    *pageFile         `json:"file,omitempty"`
	Answers map[string]string `json:"answers,omitempty"`
	Throws  string            `json:"throws,omitempty"`

	verdict string   // the exact title, or "" for an error box
	state   string   // the verdict's colour class: g, a or r
	text    []string // text that must be visible
}

type outcome struct {
	Name       string   `json:"name"`
	Failure    string   `json:"failure"`
	Verdict    string   `json:"verdict"`
	State      string   `json:"state"`
	Text       string   `json:"text"`
	Injected   int      `json:"injected"`
	HandlerRan bool     `json:"handlerRan"`
	Violations []string `json:"violations"`
}

// harness drives the real page in an iframe and posts back what a reader sees.
const harness = `<!DOCTYPE html><meta charset="utf-8"><body><script>
const wait = (ok, what) => new Promise((res, rej) => {
  const t0 = Date.now();
  (function poll() {
    let v; try { v = ok(); } catch {}
    if (v) return res(v);
    if (Date.now() - t0 > 30000) return rej(new Error("timed out waiting for " + what));
    setTimeout(poll, 20);
  })();
});
async function run(s) {
  const out = { name: s.name, violations: [] };
  const f = document.createElement("iframe");
  f.style = "width:1000px;height:900px";
  f.src = "/index.html?n=" + encodeURIComponent(s.name) + "#receipt=" + encodeURIComponent(JSON.stringify(s.receipt));
  document.body.append(f);
  try {
    const doc = await wait(() => f.contentDocument.getElementById("verify") && f.contentDocument, "the page");
    const win = f.contentWindow, $ = (id) => doc.getElementById(id);
    doc.addEventListener("securitypolicyviolation", (e) => out.violations.push(e.effectiveDirective + " " + e.blockedURI));
    await wait(() => !$("verify").disabled && $("vkey").value, "the verifier");
    for (const [id, v] of Object.entries(s.inputs || {})) $(id).value = v;
    for (const [fn, v] of Object.entries(s.answers || {})) win[fn] = () => v;
    if (s.throws) win.cocVerifyLeaf = () => { throw new Error(s.throws); };
    if (s.file) {
      const dt = new win.DataTransfer();
      dt.items.add(new win.File([Uint8Array.from(atob(s.file.data), (c) => c.charCodeAt(0))], s.file.name));
      $("media").files = dt.files;
    }
    $("verify").click();
    await wait(() => doc.querySelector("#output .verdict, #output .err-box"), "a result");
    const v = doc.querySelector("#output .verdict");
    out.verdict = v ? v.querySelector("h2").textContent : "";
    out.state = v ? ["g", "a", "r"].find((c) => v.classList.contains(c)) : "";
    out.text = $("output").innerText;
    out.injected = doc.querySelectorAll("#injected").length;
    const seen = out.violations.length;
    const d = doc.createElement("div");
    d.innerHTML = '<img src="/none.png" onerror="window.handlerRan = true">';
    doc.body.append(d);
    await new Promise((r) => d.firstChild.addEventListener("error", () => setTimeout(r, 0)));
    out.handlerRan = Boolean(win.handlerRan);
    out.violations.length = seen;
  } catch (e) { out.failure = String(e); }
  f.remove();
  return out;
}
(async () => {
  const outcomes = [];
  for (const s of await (await fetch("/scenarios")).json()) outcomes.push(await run(s));
  await fetch("/outcomes", { method: "POST", body: JSON.stringify(outcomes) });
})();
</script>`

// TestPageInBrowser runs the real page, with the real WebAssembly verifier, in a
// headless Chrome. It is skipped where there is no Chrome, unless
// COC_REQUIRE_BROWSER is set, as it is in CI.
func TestPageInBrowser(t *testing.T) {
	chrome := findChrome()
	if chrome == "" {
		if os.Getenv("COC_REQUIRE_BROWSER") != "" {
			t.Fatal("COC_REQUIRE_BROWSER is set but no Chrome was found")
		}
		t.Skip("no Chrome found; set CHROME to its path")
	}
	scenarios := pageScenarios(t)
	outcomes := runPage(t, chrome, scenarios)
	if len(outcomes) != len(scenarios) {
		t.Fatalf("got %d outcomes, want %d", len(outcomes), len(scenarios))
	}
	for i, s := range scenarios {
		t.Run(s.Name, func(t *testing.T) {
			o := outcomes[i]
			if o.Failure != "" {
				t.Fatal(o.Failure)
			}
			if o.Verdict != s.verdict || o.State != s.state {
				t.Errorf("verdict %q (%s), want %q (%s)\n%s", o.Verdict, o.State, s.verdict, s.state, o.Text)
			}
			for _, want := range s.text {
				if !strings.Contains(o.Text, want) {
					t.Errorf("the page does not show %q:\n%s", want, o.Text)
				}
			}
			if o.Injected != 0 {
				t.Errorf("%d values were written as HTML", o.Injected)
			}
			if o.HandlerRan {
				t.Error("the page's policy allows inline event handlers")
			}
			if len(o.Violations) != 0 {
				t.Errorf("the policy blocks something the page uses: %q", o.Violations)
			}
		})
	}
}

func pageScenarios(t *testing.T) []scenario {
	t.Helper()
	var m struct {
		Leaves []struct{ Name, Bytes string }
	}
	mustJSON(t, readFile(t, filepath.Join(fixtureDir, "manifest.json")), &m)
	logged := func(name string, binding int) map[string]any {
		for i, l := range m.Leaves {
			if l.Name == name {
				var raw []byte
				if _, err := fmt.Sscanf(l.Bytes, "%x", &raw); err != nil {
					t.Fatal(err)
				}
				return map[string]any{"leaf": raw, "index": i, "binding_index": binding}
			}
		}
		t.Fatalf("no fixture leaf %q", name)
		return nil
	}
	corpus := func(name, file string) []byte {
		return readFile(t, filepath.Join(fixtureDir, "corpus", name, file))
	}

	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(event string) map[string]any {
		a := &leaf.Attestation{SchemaVersion: 1, EventType: leaf.EventType(event), MediaType: leaf.MediaText}
		a.Sign(key)
		return map[string]any{"leaf": a.Marshal()}
	}
	batch := func(hour uint64) map[string]any {
		b := &leaf.AnchorBatch{SchemaVersion: 1, Hour: hour, Count: 1}
		b.Sign(key)
		return map[string]any{"leaf": b.Marshal(), "index": 7}
	}
	signer := fmt.Sprintf("%x", key.Public())
	otherRoot := strings.Repeat("ab", 32)
	logSaysYes := map[string]string{
		"cocVerifyInclusion": `{"included":true,"index":7,"tree_size":8,"origin":"o","cosignatures":0}`,
		"cocResolveStatus":   `{"verdict":"VERIFIED"}`,
	}
	textLeaf := map[string]any{"leaf": corpus("simhash64-text-exact", "leaf.bin")}
	text := string(corpus("simhash64-text-exact", "media.txt"))
	const partial = "Signature valid — not fully verified"

	return []scenario{
		{Name: "a logged record", Receipt: logged("identity-attestation", 1),
			verdict: "Verified record", state: "g", text: []string{"committed at index 2", "not withdrawn"}},
		{Name: "a withdrawn record", Receipt: logged("status-withdrawn-attestation", 1),
			verdict: "Identity not resolved", state: "r", text: []string{"withdrawn by HII"}},
		{Name: "a published event type", Receipt: sign("publish"),
			verdict: partial, state: "a", text: []string{"seq 0 · publish\n"}},
		{Name: "an unknown event type", Receipt: sign(marker),
			verdict: partial, state: "a", text: []string{"“" + marker + "” (not a standard event type)"}},
		{Name: "a .txt file", Receipt: textLeaf, File: &pageFile{"a.txt", []byte(text)},
			verdict: partial, state: "a", text: []string{"✓ byte-identical"}},
		{Name: "a reformatted .txt file", Receipt: textLeaf, File: &pageFile{"a.txt", []byte(text + "\n")},
			verdict: partial, state: "a", text: []string{"✗ not byte-identical", "100.0% · within threshold (distance 0.0000"}},
		{Name: "a .docx file", Receipt: textLeaf, File: &pageFile{"a.docx", docx(t, text)},
			verdict: partial, state: "a", text: []string{"not byte-identical", "threshold (distance"}},
		{Name: "a .pdf file", Receipt: textLeaf, File: &pageFile{"a.pdf", pdf("words in a document")},
			verdict: partial, state: "a", text: []string{"not byte-identical", "threshold (distance"}},
		{Name: "an .epub file", Receipt: textLeaf, File: &pageFile{"a.epub", epub(t, "book.opf", text)},
			verdict: partial, state: "a", text: []string{"not byte-identical", "threshold (distance"}},
		{Name: "an .epub that names a missing file", Receipt: textLeaf,
			File:    &pageFile{"a.epub", epub(t, marker, "")},
			verdict: partial, state: "a", text: []string{"(missing " + marker + ")"}},
		{Name: "an error from the verifier", Receipt: textLeaf,
			Answers: map[string]string{"cocVerifyLeaf": `{"error":` + quote(marker) + `}`}, text: []string{marker}},
		{Name: "an exception", Receipt: textLeaf, Throws: marker, text: []string{marker}},
		{Name: "a batch from a pinned issuer", Receipt: batch(499390), Answers: logSaysYes,
			Inputs:  map[string]string{"idroot": otherRoot + ", " + strings.ToUpper(signer)},
			verdict: "Anchor batch in the log", state: "g", text: []string{"2026-12-20 22:00:00 UTC", "✓ a pinned identity root"}},
		{Name: "a batch from another issuer", Receipt: batch(499390), Answers: logSaysYes,
			Inputs:  map[string]string{"idroot": otherRoot},
			verdict: "Not issued by HII", state: "r", text: []string{signer, "✗ not a pinned identity root"}},
		{Name: "a batch with no pinned issuer", Receipt: batch(499390), Answers: logSaysYes,
			Inputs:  map[string]string{"idroot": ""},
			verdict: partial, state: "a", text: []string{"the issuer"}},
		{Name: "a batch with a malformed pinned issuer", Receipt: batch(499390), Answers: logSaysYes,
			Inputs:  map[string]string{"idroot": signer[:62]},
			verdict: partial, state: "a", text: []string{"not 64 hex characters"}},
		{Name: "a batch with an hour beyond any date", Receipt: batch(1 << 63), Answers: logSaysYes,
			Inputs:  map[string]string{"idroot": signer},
			verdict: "Anchor batch in the log", state: "g", text: []string{"not a valid date"}},
		{Name: "a withdrawal time beyond any date", Receipt: textLeaf,
			Answers: map[string]string{"cocResolveStatus": `{"verdict":"WITHDRAWN","withdrawn":{"at":9223372036854775808}}`},
			verdict: "Withdrawn by HII", state: "r", text: []string{"not a valid date"}},
		{Name: "markup in every field", Receipt: logged("identity-attestation", 1), File: &pageFile{"a.txt", []byte("a")},
			Answers: map[string]string{
				"cocVerifyLeaf": fill(`{"kind":"attestation","signature_valid":true,"leaf_hash":$M,"work_id":$M,"event_seq":$M,"event_type":$M,"creator_id":$M,
					"content":{"algorithm_id":$M,"note":$M}}`),
				"cocVerifyInclusion": fill(`{"included":true,"index":$M,"tree_size":$M,"origin":$M,"cosignatures":$M}`),
				"cocVerifyIdentity":  fill(`{"resolved":true,"creator_id":$M,"binding_index":$M}`),
				"cocResolveStatus":   fill(`{"verdict":"WITHDRAWN","withdrawn":{"at":1,"reason":$M}}`),
			},
			verdict: "Withdrawn by HII", state: "r", text: []string{"(" + marker + ")", "signed by " + marker}},
		{Name: "markup in every message", Receipt: logged("identity-attestation", 1),
			Answers: map[string]string{
				"cocVerifyLeaf":      fill(`{"kind":$M,"signature_valid":true,"leaf_hash":$M,"creator_id":$M}`),
				"cocVerifyInclusion": fill(`{"error":$M}`),
				"cocResolveStatus":   fill(`{"verdict":"INDETERMINATE","indeterminate_reason":$M,"indeterminate_detail":$M}`),
			},
			verdict: partial, state: "a", text: []string{"could not complete: " + marker, "Detail: " + marker}},
	}
}

func fill(s string) string { return strings.ReplaceAll(s, "$M", quote(marker)) }

func quote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func runPage(t *testing.T, chrome string, scenarios []scenario) []outcome {
	t.Helper()
	built := t.TempDir()
	build := exec.Command("go", "build", "-o", filepath.Join(built, "cocverify.wasm"), ".")
	build.Env = append(os.Environ(), "GOOS=js", "GOARCH=wasm")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build the verifier: %v\n%s", err, out)
	}
	root, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		t.Fatal(err)
	}
	wasmExec := readFile(t, filepath.Join(strings.TrimSpace(string(root)), "lib", "wasm", "wasm_exec.js"))
	if err := os.WriteFile(filepath.Join(built, "wasm_exec.js"), wasmExec, 0o600); err != nil {
		t.Fatal(err)
	}
	var m struct {
		Origin string `json:"origin"`
		VKey   string `json:"vkey"`
		IDRoot string `json:"id_root"`
	}
	mustJSON(t, readFile(t, filepath.Join(fixtureDir, "manifest.json")), &m)

	done := make(chan []outcome, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /harness", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, harness)
	})
	mux.HandleFunc("GET /scenarios", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(scenarios)
	})
	mux.HandleFunc("POST /outcomes", func(_ http.ResponseWriter, r *http.Request) {
		var o []outcome
		_ = json.NewDecoder(r.Body).Decode(&o)
		done <- o
	})
	mux.HandleFunc("GET /config.json", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"origin": m.Origin, "vkey": m.VKey, "idRoot": m.IDRoot})
	})
	page := http.FileServer(http.Dir(webDir))
	mux.Handle("GET /index.html", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "index.html", time.Time{}, bytes.NewReader(readFile(t, filepath.Join(webDir, "index.html"))))
	}))
	mux.Handle("GET /hii-logo.png", page)
	mux.Handle("GET /vendor/", page)
	mux.Handle("GET /cocverify.wasm", http.FileServer(http.Dir(built)))
	mux.Handle("GET /wasm_exec.js", http.FileServer(http.Dir(built)))
	mux.Handle("GET /status/", http.FileServer(http.Dir(fixtureDir)))
	mux.Handle("GET /", http.FileServer(http.Dir(filepath.Join(fixtureDir, "log"))))
	srv := httptest.NewServer(mux)
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	args := []string{"--headless=new", "--user-data-dir=" + t.TempDir(), "--no-first-run",
		"--no-default-browser-check", "--disable-background-networking", "--disable-gpu"}
	if os.Getenv("CI") != "" {
		args = append(args, "--no-sandbox") // runners may not allow Chrome's sandbox; only local files are opened
	}
	cmd := exec.CommandContext(ctx, chrome, append(args, srv.URL+"/harness")...)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()
	select {
	case o := <-done:
		return o
	case <-ctx.Done():
		t.Fatal("the browser did not finish")
		return nil
	}
}

func findChrome() string {
	for _, c := range []string{os.Getenv("CHROME"), "google-chrome", "google-chrome-stable", "chromium", "chromium-browser",
		"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"} {
		if p, err := exec.LookPath(c); c != "" && err == nil {
			return p
		}
	}
	return ""
}

func zipped(t *testing.T, files ...[2]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	for _, f := range files {
		w, err := z.Create(f[0])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(f[1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

var escapeXML = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;")

func docx(t *testing.T, text string) []byte {
	return zipped(t,
		[2]string{"[Content_Types].xml", `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>`},
		[2]string{"_rels/.rels", `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="r1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>`},
		[2]string{"word/document.xml", `<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>` + escapeXML.Replace(text) + `</w:t></w:r></w:p></w:body></w:document>`})
}

// epub's package file is always book.opf; opfPath is what the container names.
func epub(t *testing.T, opfPath, text string) []byte {
	return zipped(t,
		[2]string{"META-INF/container.xml", `<container xmlns="urn:oasis:names:tc:opendocument:xmlns:container"><rootfiles><rootfile full-path="` + escapeXML.Replace(opfPath) + `"/></rootfiles></container>`},
		[2]string{"book.opf", `<package xmlns="http://www.idpf.org/2007/opf"><manifest><item id="a" href="a.xhtml" media-type="application/xhtml+xml"/></manifest><spine><itemref idref="a"/></spine></package>`},
		[2]string{"a.xhtml", `<html xmlns="http://www.w3.org/1999/xhtml"><body><p>` + escapeXML.Replace(text) + `</p></body></html>`})
}

func pdf(text string) []byte {
	content := "BT /F1 12 Tf 72 720 Td (" + text + ") Tj ET"
	var b bytes.Buffer
	b.WriteString("%PDF-1.4\n")
	var offsets []int
	for i, o := range []string{
		"<</Type/Catalog/Pages 2 0 R>>",
		"<</Type/Pages/Kids[3 0 R]/Count 1>>",
		"<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]/Contents 4 0 R/Resources<</Font<</F1 5 0 R>>>>>>",
		fmt.Sprintf("<</Length %d>>stream\n%s\nendstream", len(content), content),
		"<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>",
	} {
		offsets = append(offsets, b.Len())
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, o)
	}
	xref := b.Len()
	fmt.Fprintf(&b, "xref\n0 6\n0000000000 65535 f \n")
	for _, o := range offsets {
		fmt.Fprintf(&b, "%010d 00000 n \n", o)
	}
	fmt.Fprintf(&b, "trailer\n<</Size 6/Root 1 0 R>>\nstartxref\n%d\n%%%%EOF\n", xref)
	return b.Bytes()
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustJSON(t *testing.T, b []byte, v any) {
	t.Helper()
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatal(err)
	}
}
