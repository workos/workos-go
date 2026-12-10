// @oagen-ignore-file

package workos_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/workos/workos-go/v11"
)

// ---------------------------------------------------------------------------
// The code that the documentation shows
// ---------------------------------------------------------------------------

// requestCookies is the code that the documentation of JoinSessionCookie
// shows. It gives the cookies and the cookie names of a request. If a name
// occurs two times, the first one counts.
func requestCookies(r *http.Request) (map[string]string, []string) {
	cookies := map[string]string{}
	var names []string
	for _, cookie := range r.Cookies() {
		if _, ok := cookies[cookie.Name]; !ok {
			cookies[cookie.Name] = cookie.Value
			names = append(names, cookie.Name)
		}
	}
	return cookies, names
}

// writeSessionCookies is the write path that the documentation of
// SplitSessionCookie shows.
func writeSessionCookies(w http.ResponseWriter, result *workos.SplitSessionCookieResult) {
	for _, stale := range result.StaleNames {
		http.SetCookie(w, &http.Cookie{Name: stale, Path: "/", MaxAge: -1, Secure: true})
	}
	for _, cookie := range result.Cookies {
		http.SetCookie(w, &http.Cookie{
			Name: cookie.Name, Value: cookie.Value,
			Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
		})
	}
}

// requestWithCookies makes a request that has one Cookie header with the
// pairs in sequence, as a browser sends them.
func requestWithCookies(pairs []workos.SessionCookie) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	parts := make([]string, 0, len(pairs))
	for _, pair := range pairs {
		parts = append(parts, pair.Name+"="+pair.Value)
	}
	if len(parts) > 0 {
		r.Header.Set("Cookie", strings.Join(parts, "; "))
	}
	return r
}

// ---------------------------------------------------------------------------
// Calculations of the tests. They do not call the functions of the SDK.
// ---------------------------------------------------------------------------

const testLightBytes = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_."

var (
	testMarkerPattern = regexp.MustCompile(`\Achunks-([1-9][0-9]{0,2})-([0-9a-f]{16})\z`)
	testDigitsPattern = regexp.MustCompile(`\A[0-9]+\z`)
)

// testCookieSize gives the size of a text: 1 for each byte in testLightBytes
// and 3 for each other byte.
func testCookieSize(text string) int {
	size := 0
	for i := 0; i < len(text); i++ {
		if strings.IndexByte(testLightBytes, text[i]) >= 0 {
			size++
		} else {
			size += 3
		}
	}
	return size
}

// testTotalSize gives the size of all cookies together: name, "=" and value
// of each cookie, and 2 for each cookie after the first one.
func testTotalSize(cookies []workos.SessionCookie) int {
	total := 0
	for i, cookie := range cookies {
		if i > 0 {
			total += 2
		}
		total += testCookieSize(cookie.Name) + 1 + testCookieSize(cookie.Value)
	}
	return total
}

func testTag(value string) string {
	digest := sha256.Sum256([]byte(value))
	return hex.EncodeToString(digest[:])[:16]
}

func testMarker(count int, value string) string {
	return "chunks-" + strconv.Itoa(count) + "-" + testTag(value)
}

// testIsSessionCookieName tells if candidate is name, or name with "_" and
// ASCII digits after it.
func testIsSessionCookieName(name, candidate string) bool {
	if candidate == name {
		return true
	}
	return strings.HasPrefix(candidate, name+"_") && testDigitsPattern.MatchString(candidate[len(name)+1:])
}

func cookieMap(cookies []workos.SessionCookie) map[string]string {
	jar := make(map[string]string, len(cookies))
	for _, cookie := range cookies {
		jar[cookie.Name] = cookie.Value
	}
	return jar
}

func copyJar(jar map[string]string) map[string]string {
	out := make(map[string]string, len(jar))
	for name, value := range jar {
		out[name] = value
	}
	return out
}

func jarNames(jar map[string]string) []string {
	names := make([]string, 0, len(jar))
	for name := range jar {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func cookieNames(cookies []workos.SessionCookie) []string {
	names := make([]string, 0, len(cookies))
	for _, cookie := range cookies {
		names = append(names, cookie.Name)
	}
	return names
}

func sortedCopy(names []string) []string {
	out := append([]string{}, names...)
	sort.Strings(out)
	return out
}

// ---------------------------------------------------------------------------
// Table test: the cases of testdata/session_cookie/cases.json
// ---------------------------------------------------------------------------

const (
	sessionCookieCasesPath = "testdata/session_cookie/cases.json"
	sessionCookieCaseCount = 1257
)

// caseText is a text of the case file: a JSON string, or an object
// {repeat, bytes, offset}.
type caseText string

func (t *caseText) UnmarshalJSON(data []byte) error {
	var literal string
	if err := json.Unmarshal(data, &literal); err == nil {
		*t = caseText(literal)
		return nil
	}
	var spec struct {
		Repeat string `json:"repeat"`
		Bytes  int    `json:"bytes"`
		Offset int    `json:"offset"`
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&spec); err != nil {
		return fmt.Errorf("a text must be a string or an object {repeat, bytes, offset}: %w", err)
	}
	if spec.Repeat == "" || spec.Bytes < 0 || spec.Offset < 0 {
		return errors.New("a text object must have a repeat member, and no negative number")
	}
	text := make([]byte, spec.Bytes)
	for i := range text {
		text[i] = spec.Repeat[(spec.Offset+i)%len(spec.Repeat)]
	}
	*t = caseText(text)
	return nil
}

// casePair is a [cookie name, cookie value] pair of the case file.
type casePair struct {
	Name  string
	Value string
}

func (p *casePair) UnmarshalJSON(data []byte) error {
	var raw []json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	if len(raw) != 2 {
		return errors.New("a pair must have 2 elements")
	}
	if err := json.Unmarshal(raw[0], &p.Name); err != nil {
		return err
	}
	var value caseText
	if err := json.Unmarshal(raw[1], &value); err != nil {
		return err
	}
	p.Value = string(value)
	return nil
}

func casePairs(pairs []casePair) []workos.SessionCookie {
	out := make([]workos.SessionCookie, 0, len(pairs))
	for _, pair := range pairs {
		out = append(out, workos.SessionCookie{Name: pair.Name, Value: pair.Value})
	}
	return out
}

func caseJar(jar map[string]caseText) map[string]string {
	if jar == nil {
		return nil
	}
	out := make(map[string]string, len(jar))
	for name, value := range jar {
		out[name] = string(value)
	}
	return out
}

type sessionCookieCase struct {
	ID string `json:"id"`
	Fn string `json:"fn"`
	In *struct {
		Name          string              `json:"name"`
		Value         caseText            `json:"value"`
		ExistingNames []string            `json:"existing_names"`
		MaxTotalSize  *int64              `json:"max_total_size"`
		MaxCookieSize *int64              `json:"max_cookie_size"`
		Cookies       map[string]caseText `json:"cookies"`
		CookiePairs   []casePair          `json:"cookie_pairs"`
	} `json:"in"`
	Scenario *struct {
		Name          string     `json:"name"`
		Jar           []casePair `json:"jar"`
		Value         caseText   `json:"value"`
		MaxTotalSize  *int64     `json:"max_total_size"`
		MaxCookieSize *int64     `json:"max_cookie_size"`
	} `json:"scenario"`
	Expect json.RawMessage `json:"expect"`
	Error  string          `json:"error"`
}

type sessionCookieCaseFile struct {
	About    string              `json:"about"`
	Text     string              `json:"text"`
	Split    string              `json:"split"`
	Join     string              `json:"join"`
	Names    string              `json:"names"`
	Error    string              `json:"error"`
	Scenario string              `json:"scenario"`
	Cases    []sessionCookieCase `json:"cases"`
}

func loadSessionCookieCases(t *testing.T) []sessionCookieCase {
	t.Helper()
	data, err := os.ReadFile(sessionCookieCasesPath)
	require.NoError(t, err)
	var file sessionCookieCaseFile
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	require.NoError(t, decoder.Decode(&file))
	return file.Cases
}

// decodeExpect reads the member expect of a case. It refuses a member that
// the test does not examine.
func decodeExpect(t *testing.T, c sessionCookieCase, target any) {
	t.Helper()
	require.NotEmpty(t, c.Expect, "the case has no result")
	decoder := json.NewDecoder(bytes.NewReader(c.Expect))
	decoder.DisallowUnknownFields()
	require.NoError(t, decoder.Decode(target))
}

// caseSize gives a size of the case file as an int. It skips the case if the
// int type of the platform cannot hold the number.
func caseSize(t *testing.T, size int64) int {
	t.Helper()
	if int64(int(size)) != size {
		t.Skipf("the int type of this platform cannot hold %d", size)
	}
	return int(size)
}

func callSplit(t *testing.T, name, value string, existingNames []string, maxTotalSize int, maxCookieSize *int64) (*workos.SplitSessionCookieResult, error) {
	t.Helper()
	if maxCookieSize == nil {
		return workos.SplitSessionCookie(name, value, existingNames, maxTotalSize)
	}
	return workos.SplitSessionCookieWithMaxCookieSize(name, value, existingNames, maxTotalSize, caseSize(t, *maxCookieSize))
}

func TestSessionCookieCases(t *testing.T) {
	cases := loadSessionCookieCases(t)
	require.Len(t, cases, sessionCookieCaseCount)

	seen := map[string]bool{}
	for _, c := range cases {
		require.False(t, seen[c.ID], "the id %s occurs two times", c.ID)
		seen[c.ID] = true
		if c.Error != "" {
			require.Equal(t, "invalid_argument", c.Error, c.ID)
			require.Empty(t, c.Expect, "the case %s has an error and a result", c.ID)
		}
		t.Run(c.ID, func(t *testing.T) {
			switch c.Fn {
			case "split":
				runSplitCase(t, c)
			case "join":
				runJoinCase(t, c)
			case "names":
				runNamesCase(t, c)
			case "scenario":
				runScenarioCase(t, c)
			default:
				t.Fatalf("the function %q is not known", c.Fn)
			}
		})
	}
}

func runSplitCase(t *testing.T, c sessionCookieCase) {
	require.NotNil(t, c.In)
	require.NotNil(t, c.In.MaxTotalSize)
	maxTotalSize := caseSize(t, *c.In.MaxTotalSize)
	existingNames := slices.Clone(c.In.ExistingNames)

	result, err := callSplit(t, c.In.Name, string(c.In.Value), c.In.ExistingNames, maxTotalSize, c.In.MaxCookieSize)
	require.Equal(t, existingNames, c.In.ExistingNames, "split changed existingNames")
	if c.Error != "" {
		require.Error(t, err)
		require.Nil(t, result)
		return
	}
	var expect struct {
		Cookies    []casePair `json:"cookies"`
		StaleNames []string   `json:"stale_names"`
	}
	decodeExpect(t, c, &expect)
	require.NoError(t, err)
	require.NotNil(t, result)
	require.Equal(t, casePairs(expect.Cookies), result.Cookies)
	require.Equal(t, expect.StaleNames, result.StaleNames)
}

func runJoinCase(t *testing.T, c sessionCookieCase) {
	require.NotNil(t, c.In)
	cookies := caseJar(c.In.Cookies)
	if c.In.CookiePairs != nil {
		require.Nil(t, c.In.Cookies)
		pairs := casePairs(c.In.CookiePairs)
		r := requestWithCookies(pairs)
		// The reader of net/http must give the pairs of the case.
		read := make([]workos.SessionCookie, 0, len(pairs))
		for _, cookie := range r.Cookies() {
			read = append(read, workos.SessionCookie{Name: cookie.Name, Value: cookie.Value})
		}
		require.Equal(t, pairs, read)
		cookies, _ = requestCookies(r)
	}
	before := copyJar(cookies)

	value, ok := workos.JoinSessionCookie(c.In.Name, cookies)
	require.Equal(t, before, copyJar(cookies), "join changed cookies")
	if c.Error != "" {
		require.False(t, ok)
		require.Empty(t, value)
		return
	}
	var expect *caseText
	decodeExpect(t, c, &expect)
	if expect == nil {
		require.False(t, ok)
		require.Empty(t, value)
		return
	}
	require.True(t, ok)
	require.Equal(t, string(*expect), value)
}

func runNamesCase(t *testing.T, c sessionCookieCase) {
	require.NotNil(t, c.In)
	existingNames := slices.Clone(c.In.ExistingNames)

	names := workos.SessionCookieNames(c.In.Name, c.In.ExistingNames)
	require.Equal(t, existingNames, c.In.ExistingNames, "names changed existingNames")
	if c.Error != "" {
		require.Nil(t, names)
		return
	}
	var expect []string
	decodeExpect(t, c, &expect)
	require.NotNil(t, names)
	require.Equal(t, expect, names)
}

// runScenarioCase calls the three functions in sequence:
//
//  1. Join the start jar.
//  2. Split the new value. The names of the start jar are existingNames.
//  3. Jar A: write the cookies and do not delete the stale names. Join.
//  4. Jar B: delete the stale names and write the cookies. Join.
//  5. The session cookie names of jar B are the names of the cookies.
//  6. Logout for jar A and for jar B: delete the session cookie names. Join.
func runScenarioCase(t *testing.T, c sessionCookieCase) {
	require.NotNil(t, c.Scenario)
	require.NotNil(t, c.Scenario.MaxTotalSize)
	s := c.Scenario
	name, value := s.Name, string(s.Value)
	var expect struct {
		JoinBefore       *caseText           `json:"join_before"`
		Cookies          []casePair          `json:"cookies"`
		StaleNames       []string            `json:"stale_names"`
		JarWithoutDelete map[string]caseText `json:"jar_without_delete"`
		JarWithDelete    map[string]caseText `json:"jar_with_delete"`
		Join             caseText            `json:"join"`
		JarAfterLogout   map[string]caseText `json:"jar_after_logout"`
	}
	decodeExpect(t, c, &expect)
	require.Equal(t, value, string(expect.Join))

	start := map[string]string{}
	var existingNames []string
	for _, pair := range s.Jar {
		_, twice := start[pair.Name]
		require.False(t, twice, "the start jar has the name %s two times", pair.Name)
		start[pair.Name] = pair.Value
		existingNames = append(existingNames, pair.Name)
	}

	// Step 1.
	before, ok := workos.JoinSessionCookie(name, start)
	if expect.JoinBefore == nil {
		require.False(t, ok)
		require.Empty(t, before)
	} else {
		require.True(t, ok)
		require.Equal(t, string(*expect.JoinBefore), before)
	}

	// Step 2.
	result, err := callSplit(t, name, value, existingNames, caseSize(t, *s.MaxTotalSize), s.MaxCookieSize)
	require.NoError(t, err)
	require.Equal(t, casePairs(expect.Cookies), result.Cookies)
	require.Equal(t, expect.StaleNames, result.StaleNames)

	// Step 3.
	jarA := copyJar(start)
	for _, cookie := range result.Cookies {
		jarA[cookie.Name] = cookie.Value
	}
	require.Equal(t, caseJar(expect.JarWithoutDelete), jarA)
	joined, ok := workos.JoinSessionCookie(name, jarA)
	require.True(t, ok)
	require.Equal(t, value, joined)

	// Step 4.
	jarB := copyJar(start)
	for _, stale := range result.StaleNames {
		delete(jarB, stale)
	}
	for _, cookie := range result.Cookies {
		jarB[cookie.Name] = cookie.Value
	}
	require.Equal(t, caseJar(expect.JarWithDelete), jarB)
	joined, ok = workos.JoinSessionCookie(name, jarB)
	require.True(t, ok)
	require.Equal(t, value, joined)

	// Step 5.
	require.Equal(t, sortedCopy(cookieNames(result.Cookies)), sortedCopy(workos.SessionCookieNames(name, jarNames(jarB))))

	// Step 6.
	for _, jar := range []map[string]string{jarA, jarB} {
		for _, stale := range workos.SessionCookieNames(name, jarNames(jar)) {
			delete(jar, stale)
		}
		require.Equal(t, caseJar(expect.JarAfterLogout), jar)
		joined, ok := workos.JoinSessionCookie(name, jar)
		require.False(t, ok)
		require.Empty(t, joined)
	}
}

// ---------------------------------------------------------------------------
// Property tests. The generator has a fixed seed, so each run has the same
// inputs.
// ---------------------------------------------------------------------------

const (
	sessionCookiePropertyRuns = 1500
	sessionCookieNoLimit      = 1000000000

	testNameSpecials = ".*+^|"
	testNameChars    = "abcXYZ019_-!#&'`~"
	testURLChars     = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	testBase64Chars  = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	testValueChars   = "!#$%&'()*+-./0123456789:<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[]^_`abcdefghijklmnopqrstuvwxyz{|}~"
	testHeavyChars   = "!#$%&'()*+/:<=>?@[]^`{|}~"
)

var (
	testPlainNames = []string{"s", "session", "wos-session", "wos_session", "a_1", "s_", "7", "0", "x-y", "S", "s_0"}
	// Each suffix makes a name that is not a session cookie name.
	testNotSessionSuffixes = []string{
		"_x", "_", "_1_2", "_-1", "X", "_1x", "_x1", "__0", "_0_", "_ 0", "_0 ", "_\u0663", "_1\n",
		"0", "-0", "_+1", "_\uff11", "_1\u0662", ".0", ".1", "_\xff", "_0\xff", "_:", "_/", "_1:", "_/1",
	}
	// Each suffix makes a session cookie name.
	testSessionSuffixes = []string{"_00", "_01", "_007", "_999", "_1000", "_18446744073709551616", "_12", "_40"}
	// A name with "@" is not valid, so these names are never session cookie names.
	testOtherNames = []string{"theme@", "csrf@_0", "@", "x@_1", "@s", "a@b_2", "\xff@\xfe"}
	// Head values that are not markers.
	testPlainHeads = []string{
		"old", "x", "chunks-2", "chunks-1", "0", " ", "caf\u00e9", "\xff\xfe", "OLD-OLD-OLD", "chunks-01",
		"chunks-999", "chunks-2-0123456789ABCDEF", "chunks-0-e3b0c44298fc1c14", "chunks-2-0123456789abcde",
		"chunks-1000-0123456789abcdef", "Chunks-3-0123456789abcdef", "chunks-3-0123456789abcdef ",
	}
)

type sessionCookieGen struct {
	r *rand.Rand
}

func newSessionCookieGen() *sessionCookieGen {
	return &sessionCookieGen{r: rand.New(rand.NewPCG(20261204, 3936))}
}

func (g *sessionCookieGen) pick(items []string) string {
	return items[g.r.IntN(len(items))]
}

func (g *sessionCookieGen) text(alphabet string, length int) string {
	text := make([]byte, length)
	for i := range text {
		text[i] = alphabet[g.r.IntN(len(alphabet))]
	}
	return string(text)
}

// name gives a valid cookie name. More than half of the names have characters
// that are special in a regular expression.
func (g *sessionCookieGen) name() string {
	switch g.r.IntN(4) {
	case 0:
		return g.pick(testPlainNames)
	case 1:
		return g.text(testNameChars+testNameSpecials, 1+g.r.IntN(20))
	}
	length := 1 + g.r.IntN(5)
	name := make([]byte, length)
	for i := range name {
		if g.r.IntN(2) == 0 {
			name[i] = testNameSpecials[g.r.IntN(len(testNameSpecials))]
		} else {
			name[i] = testNameChars[g.r.IntN(len(testNameChars))]
		}
	}
	return string(name)
}

// value gives a valid cookie value that is not a marker.
func (g *sessionCookieGen) value(length int) string {
	alphabets := []string{testURLChars, testBase64Chars, testValueChars, testHeavyChars}
	for {
		value := g.text(alphabets[g.r.IntN(len(alphabets))], length)
		if !testMarkerPattern.MatchString(value) {
			return value
		}
	}
}

// pieces divides a text into count parts that are not empty.
func (g *sessionCookieGen) pieces(text string, count int) []string {
	if count > len(text) {
		count = len(text)
	}
	cuts := g.r.Perm(len(text) - 1)[:count-1]
	sort.Ints(cuts)
	parts := make([]string, 0, count)
	start := 0
	for _, cut := range cuts {
		parts = append(parts, text[start:cut+1])
		start = cut + 1
	}
	return append(parts, text[start:])
}

// splitInput is one input for which SplitSessionCookie must give a result.
type splitInput struct {
	name          string
	value         string
	maxCookieSize int
	// jar contains the request cookies at the start: one cookie for each name.
	jar []workos.SessionCookie
	// session tells if a name of jar is a session cookie name of name. The
	// generator knows this from how it made the name.
	session map[string]bool
	// earlier is the session that JoinSessionCookie must give for jar.
	earlier   string
	earlierOK bool
}

func (in splitInput) existingNames() []string {
	return cookieNames(in.jar)
}

func (in splitInput) split(t *testing.T) *workos.SplitSessionCookieResult {
	t.Helper()
	var result *workos.SplitSessionCookieResult
	var err error
	if in.maxCookieSize == workos.DefaultMaxCookieSize {
		result, err = workos.SplitSessionCookie(in.name, in.value, in.existingNames(), sessionCookieNoLimit)
	} else {
		result, err = workos.SplitSessionCookieWithMaxCookieSize(in.name, in.value, in.existingNames(), sessionCookieNoLimit, in.maxCookieSize)
	}
	require.NoError(t, err)
	require.NotNil(t, result)
	return result
}

// input gives a name, a value, a cookie size and a start jar.
func (g *sessionCookieGen) input() splitInput {
	in := splitInput{name: g.name(), session: map[string]bool{}}
	if g.r.IntN(3) == 0 {
		// The default cookie size, and a value near the sizes of a real session.
		in.maxCookieSize = workos.DefaultMaxCookieSize
		lengths := []int{1, 10, 500, 3000, 3900, 3920, 3936, 3950, 5500, 9900, 12000}
		in.value = g.value(lengths[g.r.IntN(len(lengths))] + g.r.IntN(8))
	} else {
		// A small cookie size. The head cookie and each chunk cookie fit.
		in.maxCookieSize = testCookieSize(in.name) + 1 + 27 + g.r.IntN(90)
		in.value = g.value(1 + g.r.IntN(600))
	}
	g.fillJar(&in)
	return in
}

// fillJar makes the request cookies at the start. The jar can have the
// cookies of an earlier session and a head cookie of another session. It can
// have too few or too many chunk cookies. It can have names with zeros before
// the index, and cookies of other names.
func (g *sessionCookieGen) fillJar(in *splitInput) {
	add := func(name, value string, session bool) {
		if _, ok := in.session[name]; ok {
			return
		}
		in.session[name] = session
		in.jar = append(in.jar, workos.SessionCookie{Name: name, Value: value})
	}
	chunkName := func(index int) string { return in.name + "_" + strconv.Itoa(index) }

	switch g.r.IntN(6) {
	case 0:
		// No head cookie.
	case 1:
		// An earlier session in one cookie.
		in.earlier, in.earlierOK = g.pick(testPlainHeads), true
		add(in.name, in.earlier, true)
	case 2:
		// An empty head cookie.
		add(in.name, "", true)
	case 3:
		// A full earlier session in chunk cookies.
		earlier := g.value(2 + g.r.IntN(300))
		parts := g.pieces(earlier, 1+g.r.IntN(12))
		for index, part := range parts {
			add(chunkName(index), part, true)
		}
		add(in.name, testMarker(len(parts), earlier), true)
		in.earlier, in.earlierOK = earlier, true
	case 4:
		// A head cookie of another session: the chunk cookies do not agree with its tag.
		earlier := g.value(2 + g.r.IntN(300))
		parts := g.pieces(earlier, 1+g.r.IntN(12))
		for index, part := range parts {
			add(chunkName(index), part, true)
		}
		add(in.name, testMarker(len(parts), earlier+"x"), true)
	case 5:
		// Too few chunk cookies for the head cookie.
		earlier := g.value(3 + g.r.IntN(300))
		parts := g.pieces(earlier, 2+g.r.IntN(11))
		missing := g.r.IntN(len(parts))
		for index, part := range parts {
			if index != missing {
				add(chunkName(index), part, true)
			}
		}
		// No other cookie of the jar gets this name.
		in.session[chunkName(missing)] = true
		add(in.name, testMarker(len(parts), earlier), true)
	}
	// Chunk cookies that are not part of the earlier session.
	for count := g.r.IntN(4); count > 0; count-- {
		add(chunkName(g.r.IntN(30)), g.value(1+g.r.IntN(40)), true)
	}
	for count := g.r.IntN(4); count > 0; count-- {
		add(in.name+g.pick(testSessionSuffixes), g.value(1+g.r.IntN(40)), true)
	}
	for count := g.r.IntN(5); count > 0; count-- {
		add(in.name+g.pick(testNotSessionSuffixes), g.pick(testPlainHeads), false)
	}
	for count := g.r.IntN(4); count > 0; count-- {
		add(g.pick(testOtherNames), g.pick(testPlainHeads), false)
	}
	g.r.Shuffle(len(in.jar), func(i, j int) { in.jar[i], in.jar[j] = in.jar[j], in.jar[i] })
}

// eachSplitInput calls check for each input of the generator.
func eachSplitInput(t *testing.T, check func(t *testing.T, in splitInput, result *workos.SplitSessionCookieResult)) {
	t.Helper()
	g := newSessionCookieGen()
	chunked := 0
	for run := 0; run < sessionCookiePropertyRuns; run++ {
		in := g.input()
		// The generator must know the kind of each name.
		for name, session := range in.session {
			require.Equal(t, session, testIsSessionCookieName(in.name, name), "name %q, candidate %q", in.name, name)
		}
		func() {
			defer func() {
				if t.Failed() {
					t.Logf("run %d: name %q, value of %d bytes, cookie size %d", run, in.name, len(in.value), in.maxCookieSize)
				}
			}()
			result := in.split(t)
			if len(result.Cookies) > 1 {
				chunked++
			}
			check(t, in, result)
		}()
	}
	require.Greater(t, chunked, sessionCookiePropertyRuns/4, "too few inputs with chunk cookies")
	require.Less(t, chunked, sessionCookiePropertyRuns, "no input with one cookie")
}

// P1: JoinSessionCookie gives the value back from the cookies of
// SplitSessionCookie.
func TestSessionCookieProperty_P1_RoundTrip(t *testing.T) {
	eachSplitInput(t, func(t *testing.T, in splitInput, result *workos.SplitSessionCookieResult) {
		value, ok := workos.JoinSessionCookie(in.name, cookieMap(result.Cookies))
		require.True(t, ok)
		require.Equal(t, in.value, value)
	})
}

// P2: the cookies of an earlier session do not change the result, also if the
// application does not delete the stale names.
func TestSessionCookieProperty_P2_NoEarlierSession(t *testing.T) {
	eachSplitInput(t, func(t *testing.T, in splitInput, result *workos.SplitSessionCookieResult) {
		jar := cookieMap(in.jar)
		earlier, ok := workos.JoinSessionCookie(in.name, jar)
		require.Equal(t, in.earlierOK, ok)
		require.Equal(t, in.earlier, earlier)

		for _, cookie := range result.Cookies {
			jar[cookie.Name] = cookie.Value
		}
		value, ok := workos.JoinSessionCookie(in.name, jar)
		require.True(t, ok)
		require.Equal(t, in.value, value)
	})
}

// P3: the application deletes the stale names and writes the cookies. The
// session cookie names in the jar are then the names of the cookies. Each
// other cookie does not change.
func TestSessionCookieProperty_P3_Cleanup(t *testing.T) {
	eachSplitInput(t, func(t *testing.T, in splitInput, result *workos.SplitSessionCookieResult) {
		start := cookieMap(in.jar)
		written := cookieMap(result.Cookies)
		require.Len(t, written, len(result.Cookies), "a cookie name occurs two times")

		// The stale names: each session cookie name of the start jar that
		// is not a written name, in the sequence of the start jar.
		expectStale := []string{}
		for _, cookie := range in.jar {
			if _, ok := written[cookie.Name]; in.session[cookie.Name] && !ok {
				expectStale = append(expectStale, cookie.Name)
			}
		}
		require.Equal(t, expectStale, result.StaleNames)

		jar := copyJar(start)
		for _, stale := range result.StaleNames {
			delete(jar, stale)
		}
		for _, cookie := range result.Cookies {
			jar[cookie.Name] = cookie.Value
		}
		for name, value := range jar {
			if _, ok := written[name]; ok {
				continue
			}
			require.False(t, testIsSessionCookieName(in.name, name), "the stale cookie %q stays", name)
			require.Equal(t, start[name], value)
		}
		for name := range start {
			if !in.session[name] {
				require.Contains(t, jar, name)
			}
		}
		require.Equal(t, sortedCopy(cookieNames(result.Cookies)), sortedCopy(workos.SessionCookieNames(in.name, jarNames(jar))))
	})
}

// P4: each cookie is not larger than the cookie size, and each chunk is as
// long as possible. The total size is not larger than maxTotalSize.
func TestSessionCookieProperty_P4_Size(t *testing.T) {
	eachSplitInput(t, func(t *testing.T, in splitInput, result *workos.SplitSessionCookieResult) {
		for _, cookie := range result.Cookies {
			require.LessOrEqual(t, testCookieSize(cookie.Name)+1+testCookieSize(cookie.Value), in.maxCookieSize)
		}
		chunks := result.Cookies[:len(result.Cookies)-1]
		position := 0
		for _, chunk := range chunks {
			position += len(chunk.Value)
			if position < len(in.value) {
				next := testCookieSize(in.value[position : position+1])
				require.Greater(t, testCookieSize(chunk.Name)+1+testCookieSize(chunk.Value)+next, in.maxCookieSize, "the chunk %s is not as long as possible", chunk.Name)
			}
		}

		// The total size is the limit: the same result with that number,
		// and an error with one less.
		total := testTotalSize(result.Cookies)
		same, err := workos.SplitSessionCookieWithMaxCookieSize(in.name, in.value, in.existingNames(), total, in.maxCookieSize)
		require.NoError(t, err)
		require.Equal(t, result, same)
		less, err := workos.SplitSessionCookieWithMaxCookieSize(in.name, in.value, in.existingNames(), total-1, in.maxCookieSize)
		require.Error(t, err)
		require.Nil(t, less)
	})
}

// P5: a value that fits gives one cookie with the name and the full value.
// Each other value gives chunk cookies and then the head cookie.
func TestSessionCookieProperty_P5_SmallSessionDoesNotChange(t *testing.T) {
	eachSplitInput(t, func(t *testing.T, in splitInput, result *workos.SplitSessionCookieResult) {
		if testCookieSize(in.name)+1+testCookieSize(in.value) <= in.maxCookieSize {
			require.Equal(t, []workos.SessionCookie{{Name: in.name, Value: in.value}}, result.Cookies)
			return
		}
		require.Greater(t, len(result.Cookies), 1)
		chunks := result.Cookies[:len(result.Cookies)-1]
		head := result.Cookies[len(result.Cookies)-1]
		require.Equal(t, in.name, head.Name)
		require.Equal(t, testMarker(len(chunks), in.value), head.Value)
		require.Regexp(t, testMarkerPattern, head.Value)
		var joined strings.Builder
		for index, chunk := range chunks {
			require.Equal(t, in.name+"_"+strconv.Itoa(index), chunk.Name)
			require.NotEmpty(t, chunk.Value)
			joined.WriteString(chunk.Value)
		}
		require.Equal(t, in.value, joined.String())
	})
}

// P6: after the deletion of the names that SessionCookieNames gives,
// JoinSessionCookie gives no session.
func TestSessionCookieProperty_P6_Logout(t *testing.T) {
	eachSplitInput(t, func(t *testing.T, in splitInput, result *workos.SplitSessionCookieResult) {
		start := cookieMap(in.jar)
		withoutDelete := copyJar(start)
		withDelete := copyJar(start)
		for _, stale := range result.StaleNames {
			delete(withDelete, stale)
		}
		for _, cookie := range result.Cookies {
			withoutDelete[cookie.Name] = cookie.Value
			withDelete[cookie.Name] = cookie.Value
		}
		for _, jar := range []map[string]string{start, withoutDelete, withDelete} {
			for _, stale := range workos.SessionCookieNames(in.name, jarNames(jar)) {
				delete(jar, stale)
			}
			value, ok := workos.JoinSessionCookie(in.name, jar)
			require.False(t, ok)
			require.Empty(t, value)
			for name := range jar {
				require.False(t, in.session[name], "the session cookie %q stays", name)
			}
			for name, session := range in.session {
				if !session {
					require.Equal(t, start[name], jar[name])
				}
			}
		}
	})
}

// P7: hostile input gives no panic and no long run time.
func TestSessionCookieProperty_P7_HostileInput(t *testing.T) {
	started := time.Now()
	absent := func(name string, cookies map[string]string) {
		t.Helper()
		value, ok := workos.JoinSessionCookie(name, cookies)
		require.False(t, ok)
		require.Empty(t, value)
	}
	long := strings.Repeat("a", 1<<20)

	// A marker with chunk cookies that are not there.
	absent("s", map[string]string{"s": testMarker(999, "x")})
	absent("s", map[string]string{"s": testMarker(3, "abc"), "s_0": "a", "s_2": "c"})
	absent("s", map[string]string{"s": testMarker(3, "abc"), "s_1": "b", "s_2": "c"})

	// A head value for 999 chunk cookies, with 1 chunk cookie.
	absent("s", map[string]string{"s": testMarker(999, "a"), "s_0": "a"})

	// 10,000 chunk cookies and no head cookie.
	orphans := make(map[string]string, 10000)
	orphanNames := make([]string, 0, 10000)
	for index := 0; index < 10000; index++ {
		name := "s_" + strconv.Itoa(index)
		orphans[name] = "x"
		orphanNames = append(orphanNames, name)
	}
	absent("s", orphans)
	require.Len(t, workos.SessionCookieNames("s", orphanNames), 10000)

	// 999 chunk cookies of 1024 bytes with a tag that is not correct.
	large := map[string]string{"s": testMarker(999, "x")}
	for index := 0; index < 999; index++ {
		large["s_"+strconv.Itoa(index)] = long[:1<<10]
	}
	absent("s", large)

	// Long names and long values.
	value, ok := workos.JoinSessionCookie(long, map[string]string{long: long})
	require.True(t, ok)
	require.Equal(t, long, value)
	absent(long, map[string]string{long: testMarker(2, long), long + "_0": long})
	value, ok = workos.JoinSessionCookie("s", map[string]string{"s": testMarker(2, long+long), "s_0": long, "s_1": long})
	require.True(t, ok)
	require.Equal(t, long+long, value)
	require.Equal(t, []string{long, long + "_0"}, workos.SessionCookieNames(long, []string{long, long + "_0", long + "_", long + "x"}))
	result, err := workos.SplitSessionCookie(long, "abc", []string{long + "_7"}, sessionCookieNoLimit)
	require.Error(t, err)
	require.Nil(t, result)
	result, err = workos.SplitSessionCookie("s", long, []string{long}, sessionCookieNoLimit)
	require.NoError(t, err)
	require.Len(t, result.Cookies, 268)

	// Names and values that are not valid UTF-8, and control characters.
	hostile := map[string]string{
		"s": "\xff\xfe", "s_0": "\x00", "\xff": "x", "": "empty", "s_\xff": "x", "s\x00": "x",
		"s_" + strings.Repeat("9", 5000): "x", strings.Repeat("\xf0", 5000): "x",
	}
	value, ok = workos.JoinSessionCookie("s", hostile)
	require.True(t, ok)
	require.Equal(t, "\xff\xfe", value)
	require.Equal(t, []string{"s", "s_0", "s_" + strings.Repeat("9", 5000)}, sortedCopy(workos.SessionCookieNames("s", jarNames(hostile))))

	// Names that are not valid.
	for _, name := range []string{"", " ", "s ", "s;", "s=", "$s", "s%", "s\x00", "s\xff", "caf\u00e9", long + " "} {
		absent(name, map[string]string{name: "value"})
		require.Nil(t, workos.SessionCookieNames(name, []string{name, name + "_0"}))
		result, err := workos.SplitSessionCookie(name, "value", nil, sessionCookieNoLimit)
		require.Error(t, err)
		require.Nil(t, result)
	}

	// Head values that are markers, or almost markers, give no panic.
	g := newSessionCookieGen()
	markers, sessions := 0, 0
	for run := 0; run < sessionCookiePropertyRuns; run++ {
		chunks := []string{g.text("ab", g.r.IntN(3)), g.text("ab\xff", g.r.IntN(3))}
		tag := g.text("0123456789abcdef", 16)
		switch g.r.IntN(3) {
		case 0:
			tag = testTag(chunks[0])
		case 1:
			tag = testTag(chunks[0] + chunks[1])
		}
		head := "chunks-" + g.pick([]string{"1", "2", "2", "3", "999"}) + "-" + tag
		if g.r.IntN(2) == 0 {
			head = g.pick([]string{"chunks-", "chunks-", "chunks", "Chunks-", "chunks--", ""}) +
				g.pick([]string{"1", "2", "2", "0", "02", "1000", "", "+2", "2 ", "\xff"}) +
				g.pick([]string{"-", "-", "", "_", "--"}) +
				g.pick([]string{tag, tag, tag[:15], tag + "0", strings.ToUpper(tag), tag + " ", ""})
		}
		jar := map[string]string{"s": head, "s_0": chunks[0], "s_1": chunks[1]}
		value, ok := workos.JoinSessionCookie("s", jar)
		match := testMarkerPattern.FindStringSubmatch(head)
		if match == nil {
			require.Equal(t, head != "", ok, "head %q", head)
			require.Equal(t, head, value)
			continue
		}
		markers++
		if !ok {
			require.Empty(t, value)
			continue
		}
		sessions++
		require.Equal(t, match[2], testTag(value), "head %q", head)
		require.True(t, value == chunks[0] && match[1] == "1" || value == chunks[0]+chunks[1] && match[1] == "2", "head %q", head)
	}
	require.Greater(t, markers, sessionCookiePropertyRuns/4)
	require.Greater(t, sessions, sessionCookiePropertyRuns/100)

	require.Less(t, time.Since(started), 30*time.Second)
}

// P8: chunk cookies with no head cookie give no session. A head cookie with a
// plain value and earlier chunk cookies give the plain value.
func TestSessionCookieProperty_P8_Orphans(t *testing.T) {
	g := newSessionCookieGen()
	for run := 0; run < sessionCookiePropertyRuns; run++ {
		name := g.name()
		earlier := g.value(2 + g.r.IntN(300))
		parts := g.pieces(earlier, 1+g.r.IntN(12))
		jar := map[string]string{}
		for index, part := range parts {
			jar[name+"_"+strconv.Itoa(index)] = part
		}

		// No head cookie.
		value, ok := workos.JoinSessionCookie(name, jar)
		require.False(t, ok, "run %d", run)
		require.Empty(t, value)

		// An empty head cookie.
		jar[name] = ""
		value, ok = workos.JoinSessionCookie(name, jar)
		require.False(t, ok, "run %d", run)
		require.Empty(t, value)

		// A head cookie with a plain value.
		plain := g.pick(testPlainHeads)
		if g.r.IntN(2) == 0 {
			plain = g.value(1 + g.r.IntN(300))
		}
		jar[name] = plain
		value, ok = workos.JoinSessionCookie(name, jar)
		require.True(t, ok, "run %d", run)
		require.Equal(t, plain, value)

		// The head cookie of the chunk cookies.
		jar[name] = testMarker(len(parts), earlier)
		value, ok = workos.JoinSessionCookie(name, jar)
		require.True(t, ok, "run %d", run)
		require.Equal(t, earlier, value)
	}
}

// P9: a cookie name with characters that are special in a regular expression
// is plain text.
func TestSessionCookieProperty_P9_NameIsPlainText(t *testing.T) {
	// A name that the pattern matches, if the cookie name is a pattern.
	matches := map[string][]string{
		"a.b": {"axb", "a_b", "ab"},
		"a*":  {"a", "aa", "", "b"},
		"a+":  {"a", "aa", "aaa"},
		"^a":  {"a"},
		"a|b": {"a", "b"},
		".*":  {"", "x", "anything", "s"},
		".+":  {"x", "xyz"},
		"s.":  {"sx", "s_", "s0"},
		"^":   {"", "a"},
		"|":   {"", "a"},
		"a.":  {"ab", "a_"},
		"+":   {"a"},
		"*":   {"a"},
	}
	for name, others := range matches {
		value := strings.Repeat("abcdefghijklmnopqrstuvwxyz", 4)
		maxCookieSize := testCookieSize(name) + 1 + 40
		existing := []string{name, name + "_0", name + "_1", name + "_7", name + "_x"}
		jar := map[string]string{}
		for _, other := range others {
			existing = append(existing, other, other+"_0", other+"_1", other+"_7")
			jar[other] = "other"
			jar[other+"_0"] = "other-0"
			jar[other+"_1"] = "other-1"
		}

		require.Equal(t, []string{name, name + "_0", name + "_1", name + "_7"}, workos.SessionCookieNames(name, existing), "name %q", name)

		result, err := workos.SplitSessionCookieWithMaxCookieSize(name, value, existing, sessionCookieNoLimit, maxCookieSize)
		require.NoError(t, err, "name %q", name)
		require.Greater(t, len(result.Cookies), 2, "name %q", name)
		for _, stale := range result.StaleNames {
			require.True(t, testIsSessionCookieName(name, stale), "name %q, stale name %q", name, stale)
		}
		require.Contains(t, result.StaleNames, name+"_7")
		for index, cookie := range result.Cookies[:len(result.Cookies)-1] {
			require.Equal(t, name+"_"+strconv.Itoa(index), cookie.Name)
		}

		// The cookies of the other names do not change the result.
		for _, cookie := range result.Cookies {
			jar[cookie.Name] = cookie.Value
		}
		joined, ok := workos.JoinSessionCookie(name, jar)
		require.True(t, ok, "name %q", name)
		require.Equal(t, value, joined)

		// The cookies of the other names are not the session.
		for _, cookie := range result.Cookies {
			delete(jar, cookie.Name)
		}
		joined, ok = workos.JoinSessionCookie(name, jar)
		require.False(t, ok, "name %q", name)
		require.Empty(t, joined)
	}

	// The same property for the names of the generator.
	g := newSessionCookieGen()
	special := 0
	for run := 0; run < sessionCookiePropertyRuns; run++ {
		name := g.name()
		if !strings.ContainsAny(name, testNameSpecials) {
			continue
		}
		special++
		// Replace each special character with a letter. The result is a
		// different name.
		other := strings.Map(func(r rune) rune {
			if strings.ContainsRune(testNameSpecials, r) {
				return 'q'
			}
			return r
		}, name)
		existing := []string{other, other + "_0", name + "_0", name, other + "_12", name + "_12"}
		require.Equal(t, []string{name + "_0", name, name + "_12"}, workos.SessionCookieNames(name, existing), "name %q", name)
		value, ok := workos.JoinSessionCookie(name, map[string]string{other: "other", other + "_0": "x"})
		require.False(t, ok, "name %q", name)
		require.Empty(t, value)
	}
	require.Greater(t, special, sessionCookiePropertyRuns/4)
}

// P10: if the head cookie has the value chunks-N-T, JoinSessionCookie gives a
// value only if T is the tag of the joined value.
func TestSessionCookieProperty_P10_Binding(t *testing.T) {
	g := newSessionCookieGen()
	for run := 0; run < sessionCookiePropertyRuns; run++ {
		name := g.name()
		count := 1 + g.r.IntN(12)
		length := count + g.r.IntN(300)
		newValue := g.value(length)
		oldValue := g.value(length)
		if newValue == oldValue {
			continue
		}
		newParts := g.pieces(newValue, count)
		// The chunks of the two sessions have the same lengths.
		oldParts := make([]string, 0, count)
		position := 0
		for _, part := range newParts {
			oldParts = append(oldParts, oldValue[position:position+len(part)])
			position += len(part)
		}
		jarOf := func(head string, parts []string) map[string]string {
			jar := map[string]string{name: head}
			for index, part := range parts {
				jar[name+"_"+strconv.Itoa(index)] = part
			}
			return jar
		}
		absent := func(jar map[string]string, text string) {
			t.Helper()
			value, ok := workos.JoinSessionCookie(name, jar)
			require.False(t, ok, "run %d: %s", run, text)
			require.Empty(t, value)
		}
		newHead := testMarker(count, newValue)

		// The control: the head cookie and the chunk cookies of one session.
		value, ok := workos.JoinSessionCookie(name, jarOf(newHead, newParts))
		require.True(t, ok, "run %d", run)
		require.Equal(t, newValue, value)

		absent(jarOf(newHead, oldParts), "the chunk cookies of an earlier session")

		mixed := append([]string{}, newParts...)
		changed := g.r.IntN(count)
		mixed[changed] = oldParts[changed]
		if strings.Join(mixed, "") != newValue {
			absent(jarOf(newHead, mixed), "chunk cookies of two sessions")
		}

		// One chunk with one different character.
		one := append([]string{}, newParts...)
		at := g.r.IntN(len(one[changed]))
		different := byte('A')
		if one[changed][at] == 'A' {
			different = 'B'
		}
		one[changed] = one[changed][:at] + string(different) + one[changed][at+1:]
		absent(jarOf(newHead, one), "one chunk with one different character")

		// The correct count with a tag that is not correct.
		tag := []byte(testTag(newValue))
		at = g.r.IntN(len(tag))
		if tag[at] == '0' {
			tag[at] = '1'
		} else {
			tag[at] = '0'
		}
		absent(jarOf("chunks-"+strconv.Itoa(count)+"-"+string(tag), newParts), "a tag that is not correct")

		// The correct tag with a count that is not correct.
		if count > 1 {
			absent(jarOf(testMarker(count-1, newValue), newParts), "a count that is too small")
		}
		absent(jarOf(testMarker(count+1, newValue), newParts), "a count that is too large")
		more := jarOf(testMarker(count+1, newValue), newParts)
		more[name+"_"+strconv.Itoa(count)] = "x"
		absent(more, "one more chunk cookie")

		// The tag of one chunk.
		if count > 1 {
			absent(jarOf(testMarker(count, newParts[0]), newParts), "the tag of one chunk")
		}
	}
}

// ---------------------------------------------------------------------------
// Tests for inputs that are not in the case file
// ---------------------------------------------------------------------------

func TestJoinSessionCookie_NotValidUTF8(t *testing.T) {
	notValid := "\xff\xfe"

	t.Run("a plain head value is the result", func(t *testing.T) {
		value, ok := workos.JoinSessionCookie("s", map[string]string{"s": notValid})
		require.True(t, ok)
		require.Equal(t, notValid, value)
	})

	t.Run("a chunk value gives no session", func(t *testing.T) {
		for _, head := range []string{"chunks-1-0123456789abcdef", testMarker(1, notValid)} {
			value, ok := workos.JoinSessionCookie("s", map[string]string{"s": head, "s_0": notValid})
			require.False(t, ok, head)
			require.Empty(t, value)
		}
		// Two chunk values that are valid, with one that is not valid.
		value, ok := workos.JoinSessionCookie("s", map[string]string{
			"s": testMarker(3, "a"+notValid+"b"), "s_0": "a", "s_1": notValid, "s_2": "b",
		})
		require.False(t, ok)
		require.Empty(t, value)
	})

	t.Run("byte sequences that are not UTF-8 give no session", func(t *testing.T) {
		sequences := map[string]string{
			"a surrogate":             "\xed\xa0\x80",
			"an overlong form":        "\xc0\x80",
			"above U+10FFFF":          "\xf4\x90\x80\x80",
			"a sequence with no end":  "\xe2\x82",
			"a continuation byte":     "\x80",
			"a surrogate pair":        "\xed\xa0\xbd\xed\xb8\x80",
			"a sequence of 5 bytes":   "\xf8\x88\x80\x80\x80",
			"valid text and then one": "abc\xe2\x82",
		}
		for text, sequence := range sequences {
			value, ok := workos.JoinSessionCookie("s", map[string]string{"s": testMarker(1, sequence), "s_0": sequence})
			require.False(t, ok, text)
			require.Empty(t, value)
			// The same bytes as a plain head value are the result.
			value, ok = workos.JoinSessionCookie("s", map[string]string{"s": sequence})
			require.True(t, ok, text)
			require.Equal(t, sequence, value)
		}
	})

	t.Run("a character in two chunks is valid", func(t *testing.T) {
		// U+1F600 has the bytes F0 9F 98 80.
		value, ok := workos.JoinSessionCookie("s", map[string]string{
			"s": "chunks-2-f0443a342c5ef547", "s_0": "\xf0\x9f", "s_1": "\x98\x80",
		})
		require.True(t, ok)
		require.Equal(t, "\xf0\x9f\x98\x80", value)
		require.Equal(t, "chunks-2-f0443a342c5ef547", testMarker(2, value))

		value, ok = workos.JoinSessionCookie("s", map[string]string{
			"s": testMarker(4, "\u00e9\u20ac\U0001f600"), "s_0": "\xc3", "s_1": "\xa9\xe2\x82", "s_2": "\xac\xf0", "s_3": "\x9f\x98\x80",
		})
		require.True(t, ok)
		require.Equal(t, "\u00e9\u20ac\U0001f600", value)
	})

	t.Run("a cookie name that is not valid does not change the result", func(t *testing.T) {
		cookies := map[string]string{
			"\xff\xfe": "x", "s_\xff": "x", "s\xff": "x", "\xffs": "x", "s_0\xff": "x",
			"s": testMarker(2, "abcdef"), "s_0": "abc", "s_1": "def",
		}
		value, ok := workos.JoinSessionCookie("s", cookies)
		require.True(t, ok)
		require.Equal(t, "abcdef", value)

		value, ok = workos.JoinSessionCookie("s", map[string]string{"\xff\xfe": "x", "s\xff": "y", "s": "plain"})
		require.True(t, ok)
		require.Equal(t, "plain", value)
	})

	t.Run("an existing name that is not valid is not in the result", func(t *testing.T) {
		existing := []string{"s_\xff", "\xff\xfe", "s", "s\xff_0", "s_0\xff", "s_0", "\xffs_1", "s_\xff1", "s_5"}
		require.Equal(t, []string{"s", "s_0", "s_5"}, workos.SessionCookieNames("s", existing))

		result, err := workos.SplitSessionCookie("s", "abc", existing, sessionCookieNoLimit)
		require.NoError(t, err)
		require.Equal(t, []workos.SessionCookie{{Name: "s", Value: "abc"}}, result.Cookies)
		require.Equal(t, []string{"s_0", "s_5"}, result.StaleNames)
	})

	t.Run("a name that is not valid UTF-8 is not a valid name", func(t *testing.T) {
		for _, name := range []string{"\xff\xfe", "s\xff", "\xc3\xa9"} {
			value, ok := workos.JoinSessionCookie(name, map[string]string{name: "x"})
			require.False(t, ok)
			require.Empty(t, value)
			require.Nil(t, workos.SessionCookieNames(name, []string{name}))
			result, err := workos.SplitSessionCookie(name, "abc", nil, sessionCookieNoLimit)
			require.Error(t, err)
			require.Nil(t, result)
		}
	})

	t.Run("a value that is not valid UTF-8 gives an error from split", func(t *testing.T) {
		for _, value := range []string{notValid, "abc\xff", "caf\u00e9"} {
			result, err := workos.SplitSessionCookie("s", value, nil, sessionCookieNoLimit)
			require.Error(t, err)
			require.Nil(t, result)
		}
	})
}

// TestSessionCookie_EachByte examines each of the 256 byte values in each
// position that has a rule.
func TestSessionCookie_EachByte(t *testing.T) {
	const nameBytes = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#&'*+-.^_`|~"
	tag := testTag("x")

	for code := 0; code < 256; code++ {
		b := string([]byte{byte(code)})

		// A byte of a cookie name.
		name := "a" + b + "z"
		names := workos.SessionCookieNames(name, []string{name, name + "_0"})
		value, ok := workos.JoinSessionCookie(name, map[string]string{name: "v"})
		total := testCookieSize(name) + 1 + 1
		result, err := workos.SplitSessionCookie(name, "v", nil, total)
		if strings.Contains(nameBytes, b) {
			require.Equal(t, []string{name, name + "_0"}, names, "byte %#x", code)
			require.True(t, ok, "byte %#x", code)
			require.Equal(t, "v", value)
			require.NoError(t, err, "byte %#x", code)
			require.Equal(t, []workos.SessionCookie{{Name: name, Value: "v"}}, result.Cookies)
			result, err = workos.SplitSessionCookie(name, "v", nil, total-1)
			require.Error(t, err, "byte %#x", code)
			require.Nil(t, result)
		} else {
			require.Nil(t, names, "byte %#x", code)
			require.False(t, ok, "byte %#x", code)
			require.Empty(t, value)
			require.Error(t, err, "byte %#x", code)
			require.Nil(t, result)
		}

		// A byte of a value. The size of the byte is 1 or 3.
		text := strings.Repeat(b, 10)
		total = testCookieSize("s") + 1 + testCookieSize(text)
		result, err = workos.SplitSessionCookieWithMaxCookieSize("s", text, nil, total, total)
		if code > 0x20 && code < 0x7f && !strings.Contains("\",;\\", b) {
			require.NoError(t, err, "byte %#x", code)
			require.Equal(t, []workos.SessionCookie{{Name: "s", Value: text}}, result.Cookies)
			result, err = workos.SplitSessionCookieWithMaxCookieSize("s", text, nil, total-1, total)
			require.Error(t, err, "byte %#x", code)
			require.Nil(t, result)
			result, err = workos.SplitSessionCookieWithMaxCookieSize("s", text, nil, sessionCookieNoLimit, total-1)
			if err == nil {
				require.Greater(t, len(result.Cookies), 1, "byte %#x", code)
			}
		} else {
			require.Error(t, err, "byte %#x", code)
			require.Nil(t, result)
		}

		// A byte after the "_" of a chunk cookie name.
		digit := code >= '0' && code <= '9'
		for _, candidate := range []string{"s_" + b, "s_1" + b, "s_" + b + "1"} {
			names := workos.SessionCookieNames("s", []string{candidate})
			if digit {
				require.Equal(t, []string{candidate}, names)
			} else {
				require.Empty(t, names, "candidate %q", candidate)
			}
		}

		// A byte of the count of a head value.
		head := "chunks-" + b + "-" + tag
		value, ok = workos.JoinSessionCookie("s", map[string]string{"s": head, "s_0": "x"})
		switch {
		case b == "1":
			require.True(t, ok)
			require.Equal(t, "x", value)
		case code >= '2' && code <= '9':
			require.False(t, ok, "head %q", head)
			require.Empty(t, value)
		default:
			require.True(t, ok, "head %q", head)
			require.Equal(t, head, value)
		}
		for _, head := range []string{"chunks-1" + b + "-" + tag, "chunks-11" + b + "-" + tag} {
			value, ok = workos.JoinSessionCookie("s", map[string]string{"s": head, "s_0": "x"})
			if digit {
				require.False(t, ok, "head %q", head)
				require.Empty(t, value)
			} else {
				require.True(t, ok, "head %q", head)
				require.Equal(t, head, value)
			}
		}

		// A byte of the tag of a head value.
		for _, at := range []int{0, 7, 15} {
			head := "chunks-1-" + tag[:at] + b + tag[at+1:]
			value, ok = workos.JoinSessionCookie("s", map[string]string{"s": head, "s_0": "x"})
			switch {
			case b == tag[at:at+1]:
				require.True(t, ok)
				require.Equal(t, "x", value)
			case digit || (code >= 'a' && code <= 'f'):
				require.False(t, ok, "head %q", head)
				require.Empty(t, value)
			default:
				require.True(t, ok, "head %q", head)
				require.Equal(t, head, value)
			}
		}
	}
}

func TestSessionCookie_NilContainers(t *testing.T) {
	names := workos.SessionCookieNames("s", nil)
	require.NotNil(t, names)
	require.Empty(t, names)

	value, ok := workos.JoinSessionCookie("s", nil)
	require.False(t, ok)
	require.Empty(t, value)

	result, err := workos.SplitSessionCookie("s", "abc", nil, sessionCookieNoLimit)
	require.NoError(t, err)
	require.Equal(t, []workos.SessionCookie{{Name: "s", Value: "abc"}}, result.Cookies)
	require.NotNil(t, result.StaleNames)
	require.Empty(t, result.StaleNames)

	result, err = workos.SplitSessionCookieWithMaxCookieSize("s", "abcdefghijklmnopqrstuvwxyz", nil, sessionCookieNoLimit, 27)
	require.NoError(t, err)
	require.Equal(t, []workos.SessionCookie{
		{Name: "s_0", Value: "abcdefghijklmnopqrstuvw"},
		{Name: "s_1", Value: "xyz"},
		{Name: "s", Value: "chunks-2-71c480df93d6ae2f"},
	}, result.Cookies)
	require.Empty(t, result.StaleNames)
}

func TestSplitSessionCookie_LargeSizes(t *testing.T) {
	expect, err := workos.SplitSessionCookie("s", "abc", []string{"s_0"}, 1000000)
	require.NoError(t, err)

	t.Run("a size above 2147483647", func(t *testing.T) {
		if strconv.IntSize < 64 {
			t.Skip("the int type of this platform has 32 bits")
		}
		large := int64(1000000000000)
		result, err := workos.SplitSessionCookie("s", "abc", []string{"s_0"}, int(large))
		require.NoError(t, err)
		require.Equal(t, expect, result)

		result, err = workos.SplitSessionCookieWithMaxCookieSize("s", "abc", []string{"s_0"}, int(large), int(large))
		require.NoError(t, err)
		require.Equal(t, expect, result)
	})

	t.Run("the largest int", func(t *testing.T) {
		result, err := workos.SplitSessionCookieWithMaxCookieSize("s", "abc", []string{"s_0"}, math.MaxInt, math.MaxInt)
		require.NoError(t, err)
		require.Equal(t, expect, result)
	})

	t.Run("the smallest int gives an error", func(t *testing.T) {
		result, err := workos.SplitSessionCookieWithMaxCookieSize("s", "abc", nil, sessionCookieNoLimit, math.MinInt)
		require.Error(t, err)
		require.Nil(t, result)

		result, err = workos.SplitSessionCookieWithMaxCookieSize("s", "abc", nil, math.MinInt, 100)
		require.Error(t, err)
		require.Nil(t, result)

		for _, size := range []int{-1, 0, 1, 4} {
			result, err = workos.SplitSessionCookieWithMaxCookieSize("s", "abc", nil, sessionCookieNoLimit, size)
			require.Error(t, err, size)
			require.Nil(t, result)
		}
	})
}

func TestSessionCookie_LongNames(t *testing.T) {
	// A name of more than 255 bytes is valid.
	name := strings.Repeat("n", 300)
	existing := []string{name, name + "_0", name + "_" + strings.Repeat("7", 300), name + "_x", "other"}

	require.Equal(t, existing[:3], workos.SessionCookieNames(name, existing))
	require.Equal(t, []string{"s_" + strings.Repeat("1", 300)}, workos.SessionCookieNames("s", []string{"s_" + strings.Repeat("1", 300), "s_" + strings.Repeat("1", 300) + "x"}))

	value := strings.Repeat("v", 9000)
	result, err := workos.SplitSessionCookie(name, value, existing, sessionCookieNoLimit)
	require.NoError(t, err)
	require.Equal(t, []string{name + "_0", name + "_1", name + "_2", name}, cookieNames(result.Cookies))
	require.Equal(t, []string{name + "_" + strings.Repeat("7", 300)}, result.StaleNames)
	for _, cookie := range result.Cookies {
		require.LessOrEqual(t, len(cookie.Name)+1+len(cookie.Value), workos.DefaultMaxCookieSize)
	}

	joined, ok := workos.JoinSessionCookie(name, cookieMap(result.Cookies))
	require.True(t, ok)
	require.Equal(t, value, joined)
}

func TestSplitSessionCookie_DefaultMaxCookieSize(t *testing.T) {
	require.Equal(t, 3936, workos.DefaultMaxCookieSize)

	// The name, the "=" and the value have the size 3936.
	fits := strings.Repeat("a", 3936-len("wos-session")-1)
	result, err := workos.SplitSessionCookie("wos-session", fits, nil, sessionCookieNoLimit)
	require.NoError(t, err)
	require.Equal(t, []workos.SessionCookie{{Name: "wos-session", Value: fits}}, result.Cookies)

	// One more byte gives chunk cookies.
	result, err = workos.SplitSessionCookie("wos-session", fits+"a", nil, sessionCookieNoLimit)
	require.NoError(t, err)
	require.Equal(t, []string{"wos-session_0", "wos-session_1", "wos-session"}, cookieNames(result.Cookies))
	require.Len(t, result.Cookies[0].Value, 3936-len("wos-session_0")-1)

	// A byte that is not a letter, a digit, "-", "_" or "." has the size 3.
	heavy := strings.Repeat("+", (3936-len("wos-session")-1)/3)
	result, err = workos.SplitSessionCookie("wos-session", heavy, nil, sessionCookieNoLimit)
	require.NoError(t, err)
	require.Len(t, result.Cookies, 1)
	result, err = workos.SplitSessionCookie("wos-session", heavy+"+", nil, sessionCookieNoLimit)
	require.NoError(t, err)
	require.Len(t, result.Cookies, 3)

	// The two functions give the same result for the default size.
	g := newSessionCookieGen()
	for run := 0; run < 50; run++ {
		name, value := g.name(), g.value(1+g.r.IntN(9000))
		expect, expectErr := workos.SplitSessionCookieWithMaxCookieSize(name, value, []string{name + "_40"}, sessionCookieNoLimit, 3936)
		result, err := workos.SplitSessionCookie(name, value, []string{name + "_40"}, sessionCookieNoLimit)
		require.Equal(t, expectErr == nil, err == nil)
		require.Equal(t, expect, result)
	}
}

func TestSplitSessionCookie_ResultIsIndependent(t *testing.T) {
	existing := []string{"s_7", "s", "s_8", "other"}
	result, err := workos.SplitSessionCookie("s", "abc", existing, sessionCookieNoLimit)
	require.NoError(t, err)
	require.Equal(t, []string{"s_7", "s_8"}, result.StaleNames)

	// A change of the result does not change the input.
	result.StaleNames[0] = "changed"
	result.StaleNames = append(result.StaleNames[:1], "more")
	require.Equal(t, []string{"s_7", "s", "s_8", "other"}, existing)

	names := workos.SessionCookieNames("s", existing)
	names[0] = "changed"
	require.Equal(t, []string{"s_7", "s", "s_8", "other"}, existing)
}

// TestSessionCookie_NetHTTP writes a sealed session with http.SetCookie and
// reads it with r.Cookies. It opens no network connection.
func TestSessionCookie_NetHTTP(t *testing.T) {
	const (
		cookieName   = "wos-session"
		password     = "test-password-for-session-cookies"
		maxTotalSize = 16384
	)
	g := newSessionCookieGen()

	for _, tokenLength := range []int{200, 2100, 4000, 7300} {
		session := &workos.SessionData{
			AccessToken:  g.text(testURLChars+".", tokenLength),
			RefreshToken: g.text(testURLChars, 32),
		}
		sealed, err := workos.SealSession(session, password)
		require.NoError(t, err)

		// The request has the cookies of an earlier session with more chunks.
		request := requestWithCookies([]workos.SessionCookie{
			{Name: "theme", Value: "dark"},
			{Name: cookieName, Value: "chunks-5-0123456789abcdef"},
			{Name: cookieName + "_0", Value: "a"},
			{Name: cookieName + "_1", Value: "b"},
			{Name: cookieName + "_2", Value: "c"},
			{Name: cookieName + "_3", Value: "d"},
			{Name: cookieName + "_4", Value: "e"},
		})
		_, names := requestCookies(request)

		// The write path.
		result, err := workos.SplitSessionCookie(cookieName, sealed, names, maxTotalSize)
		require.NoError(t, err)
		recorder := httptest.NewRecorder()
		writeSessionCookies(recorder, result)

		// The browser: delete a cookie with Max-Age=0, and store each other cookie.
		browser := cookieMap([]workos.SessionCookie{
			{Name: "theme", Value: "dark"},
			{Name: cookieName, Value: "chunks-5-0123456789abcdef"},
			{Name: cookieName + "_0", Value: "a"},
			{Name: cookieName + "_1", Value: "b"},
			{Name: cookieName + "_2", Value: "c"},
			{Name: cookieName + "_3", Value: "d"},
			{Name: cookieName + "_4", Value: "e"},
		})
		lines := recorder.Header().Values("Set-Cookie")
		require.Len(t, lines, len(result.Cookies)+len(result.StaleNames))
		written := 0
		for _, line := range lines {
			pair, _, _ := strings.Cut(line, ";")
			name, value, found := strings.Cut(pair, "=")
			require.True(t, found)
			require.LessOrEqual(t, len(pair), workos.DefaultMaxCookieSize)
			require.LessOrEqual(t, len(line), 4096)
			if strings.Contains(line, "Max-Age=0") {
				delete(browser, name)
			} else {
				browser[name] = value
				written += len(pair)
			}
		}
		// http.SetCookie does not percent-encode a sealed value. The size by
		// the rule of SplitSessionCookie is about 6 percent larger than the
		// bytes that http.SetCookie writes.
		written += 2 * (len(result.Cookies) - 1)
		if len(sealed) > 2000 {
			ratio := float64(testTotalSize(result.Cookies)) / float64(written)
			require.Greater(t, ratio, 1.02)
			require.Less(t, ratio, 1.10)
		}

		// The read path.
		next := make([]workos.SessionCookie, 0, len(browser))
		for _, name := range jarNames(browser) {
			next = append(next, workos.SessionCookie{Name: name, Value: browser[name]})
		}
		cookies, names := requestCookies(requestWithCookies(next))
		joined, ok := workos.JoinSessionCookie(cookieName, cookies)
		require.True(t, ok)
		require.Equal(t, sealed, joined)
		unsealed, err := workos.Unseal[workos.SessionData](joined, password)
		require.NoError(t, err)
		require.Equal(t, session.AccessToken, unsealed.AccessToken)
		require.Equal(t, sortedCopy(cookieNames(result.Cookies)), sortedCopy(workos.SessionCookieNames(cookieName, names)))

		// The logout.
		recorder = httptest.NewRecorder()
		for _, stale := range workos.SessionCookieNames(cookieName, names) {
			http.SetCookie(recorder, &http.Cookie{Name: stale, Path: "/", MaxAge: -1, Secure: true})
		}
		for _, line := range recorder.Header().Values("Set-Cookie") {
			name, _, _ := strings.Cut(line, "=")
			require.Contains(t, line, "Max-Age=0")
			delete(browser, name)
		}
		require.Equal(t, map[string]string{"theme": "dark"}, browser)
		cookies, _ = requestCookies(requestWithCookies([]workos.SessionCookie{{Name: "theme", Value: "dark"}}))
		joined, ok = workos.JoinSessionCookie(cookieName, cookies)
		require.False(t, ok)
		require.Empty(t, joined)
	}
}

// TestSessionCookie_FirstCookieOfAName shows that the code of the
// documentation uses the first cookie of a name, as r.Cookie does.
func TestSessionCookie_FirstCookieOfAName(t *testing.T) {
	r := requestWithCookies([]workos.SessionCookie{
		{Name: "s", Value: "first"},
		{Name: "theme", Value: "dark"},
		{Name: "s", Value: "second"},
	})
	cookies, names := requestCookies(r)
	require.Equal(t, map[string]string{"s": "first", "theme": "dark"}, cookies)
	require.Equal(t, []string{"s", "theme"}, names)

	cookie, err := r.Cookie("s")
	require.NoError(t, err)
	require.Equal(t, "first", cookie.Value)

	value, ok := workos.JoinSessionCookie("s", cookies)
	require.True(t, ok)
	require.Equal(t, "first", value)
}

// TestSplitSessionCookie_MaxTotalSize shows that SplitSessionCookie gives an
// error for a sealed session that is larger than maxTotalSize.
func TestSplitSessionCookie_MaxTotalSize(t *testing.T) {
	g := newSessionCookieGen()
	sealed, err := workos.SealSession(&workos.SessionData{AccessToken: g.text(testURLChars, 7300)}, "test-password-for-session-cookies")
	require.NoError(t, err)

	result, err := workos.SplitSessionCookie("wos-session", sealed, []string{"wos-session"}, 8192)
	require.Error(t, err)
	require.Nil(t, result)

	result, err = workos.SplitSessionCookie("wos-session", sealed, []string{"wos-session"}, 16384)
	require.NoError(t, err)
	require.Len(t, result.Cookies, 4)
	require.LessOrEqual(t, testTotalSize(result.Cookies), 16384)
}

// errorText gives the text forms of an error: the message, and the text that
// the fmt verbs %v, %+v, %#v and %q give. It does the same for each error in
// the chain that errors.Unwrap gives.
func errorText(err error) string {
	var text strings.Builder
	for ; err != nil; err = errors.Unwrap(err) {
		fmt.Fprintf(&text, "%s\n%v\n%+v\n%#v\n%q\n", err.Error(), err, err, err, err)
	}
	return text.String()
}

// requireNoPart fails if text has a part of argument of 8 bytes or more.
func requireNoPart(t *testing.T, text, argument string) {
	t.Helper()
	for start := 0; start+8 <= len(argument); start++ {
		if strings.Contains(text, argument[start:start+8]) {
			t.Fatalf("the error text has a part of an argument: %q", text)
		}
	}
}

// TestSessionCookie_ErrorTextHasNoArgument shows that an error text has no
// part of 8 bytes or more of name, value or an element of existingNames. If a
// call has name and value in the incorrect sequence, the sealed session is the
// name.
func TestSessionCookie_ErrorTextHasNoArgument(t *testing.T) {
	const cookieName = "wos-session"
	g := newSessionCookieGen()

	// A sealed session that ends with "=". The "=" is not valid in a cookie
	// name. Of three token lengths in sequence, two give such a text.
	var sealed string
	for length := 3000; length < 3003 && !strings.HasSuffix(sealed, "="); length++ {
		var err error
		sealed, err = workos.SealSession(&workos.SessionData{AccessToken: g.text(testURLChars+".", length)}, "test-password-for-session-cookies")
		require.NoError(t, err)
	}
	require.True(t, strings.HasSuffix(sealed, "="))
	require.Greater(t, len(sealed), 3110)
	existingNames := []string{cookieName, cookieName + "_0", sealed, sealed + "_0"}

	calls := []struct {
		text          string
		name          string
		value         string
		maxTotalSize  int
		maxCookieSize int
	}{
		{"name and value in the incorrect sequence", sealed, cookieName, sessionCookieNoLimit, workos.DefaultMaxCookieSize},
		{"the sealed session as name and as value", sealed, sealed, sessionCookieNoLimit, workos.DefaultMaxCookieSize},
		{"an empty value", cookieName, "", sessionCookieNoLimit, workos.DefaultMaxCookieSize},
		{"a space after the value", cookieName, sealed + " ", sessionCookieNoLimit, workos.DefaultMaxCookieSize},
		{"a space before the value", cookieName, " " + sealed, sessionCookieNoLimit, workos.DefaultMaxCookieSize},
		{"a value with the form of a head cookie value", cookieName, testMarker(3, sealed), sessionCookieNoLimit, workos.DefaultMaxCookieSize},
		{"a total size that is too small", cookieName, sealed, 100, workos.DefaultMaxCookieSize},
		{"a cookie size that is too small for a chunk cookie", cookieName, sealed, sessionCookieNoLimit, 5},
		{"a cookie size that is too small for the head cookie", cookieName, sealed[:200], sessionCookieNoLimit, 30},
		{"more than 999 chunk cookies", cookieName, sealed, sessionCookieNoLimit, 19},
	}
	messages := map[string]bool{}
	for _, call := range calls {
		examine := func(result *workos.SplitSessionCookieResult, err error) {
			t.Helper()
			require.Error(t, err, call.text)
			require.Nil(t, result, call.text)
			text := errorText(err)
			requireNoPart(t, text, call.name)
			requireNoPart(t, text, call.value)
			for _, existingName := range existingNames {
				requireNoPart(t, text, existingName)
			}
			messages[err.Error()] = true
		}
		examine(workos.SplitSessionCookieWithMaxCookieSize(call.name, call.value, existingNames, call.maxTotalSize, call.maxCookieSize))
		if call.maxCookieSize == workos.DefaultMaxCookieSize {
			examine(workos.SplitSessionCookie(call.name, call.value, existingNames, call.maxTotalSize))
		}
	}
	// The calls give each of the 8 error messages of the split functions.
	require.Len(t, messages, 8)

	// JoinSessionCookie and SessionCookieNames give no error text. With the
	// sealed session as name, they give no session and no names.
	value, ok := workos.JoinSessionCookie(sealed, map[string]string{sealed: "x", sealed + "_0": "y"})
	require.False(t, ok)
	require.Empty(t, value)
	require.Nil(t, workos.SessionCookieNames(sealed, existingNames))
}

// ---------------------------------------------------------------------------
// Examples
// ---------------------------------------------------------------------------

func ExampleSplitSessionCookie() {
	// In an application, the value is the result of workos.SealSession. The
	// names are the cookie names of the request.
	sealed := strings.Repeat("a", 5000)
	names := []string{"theme", "wos-session", "wos-session_0", "wos-session_1", "wos-session_2"}

	// In this example, the smallest header limit of the server and the
	// proxies is 16384 bytes. The other headers and cookies have 4096 bytes.
	const maxTotalSize = 16384 - 4096

	result, err := workos.SplitSessionCookie("wos-session", sealed, names, maxTotalSize)
	if err != nil {
		// Write no session cookie.
		fmt.Println(err)
		return
	}
	w := httptest.NewRecorder()
	for _, stale := range result.StaleNames {
		http.SetCookie(w, &http.Cookie{Name: stale, Path: "/", MaxAge: -1, Secure: true})
		fmt.Println("delete", stale)
	}
	for _, cookie := range result.Cookies {
		http.SetCookie(w, &http.Cookie{
			Name: cookie.Name, Value: cookie.Value,
			Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
		})
		fmt.Println("write", cookie.Name, len(cookie.Value))
	}
	// Output:
	// delete wos-session_2
	// write wos-session_0 3922
	// write wos-session_1 1078
	// write wos-session 25
}

func ExampleJoinSessionCookie() {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("Cookie", "theme=dark; wos-session=chunks-2-7d1a54127b222502; wos-session_0=abc; wos-session_1=defg")

	cookies := map[string]string{}
	var names []string
	for _, cookie := range r.Cookies() {
		if _, ok := cookies[cookie.Name]; !ok {
			cookies[cookie.Name] = cookie.Value
			names = append(names, cookie.Name)
		}
	}
	sealed, ok := workos.JoinSessionCookie("wos-session", cookies)
	if !ok {
		// The request has no session.
		return
	}
	// Give the value to Client.AuthenticateSession.
	fmt.Println(sealed)
	// The names are an input of SplitSessionCookie and SessionCookieNames.
	fmt.Println(workos.SessionCookieNames("wos-session", names))
	// Output:
	// abcdefg
	// [wos-session wos-session_0 wos-session_1]
}

func ExampleSessionCookieNames() {
	names := []string{"theme", "wos-session", "wos-session_0", "wos-session_1", "wos-session_x"}

	w := httptest.NewRecorder()
	for _, stale := range workos.SessionCookieNames("wos-session", names) {
		http.SetCookie(w, &http.Cookie{Name: stale, Path: "/", MaxAge: -1, Secure: true})
	}
	for _, line := range w.Header().Values("Set-Cookie") {
		fmt.Println(line)
	}
	// Output:
	// wos-session=; Path=/; Max-Age=0; Secure
	// wos-session_0=; Path=/; Max-Age=0; Secure
	// wos-session_1=; Path=/; Max-Age=0; Secure
}
