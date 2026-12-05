// @oagen-ignore-file

package workos

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// DefaultMaxCookieSize is the largest size of one cookie that
// SplitSessionCookie gives. A browser does not store a cookie that is larger
// than 4096 bytes. The difference of 160 bytes is room for the cookie
// attributes.
const DefaultMaxCookieSize = 3936

const (
	sessionCookieMaxChunks    = 999
	sessionCookieSeparator    = "_"
	sessionCookieMarkerPrefix = "chunks-"
	sessionCookieTagLength    = 16
)

// SessionCookie is one cookie of a sealed session.
type SessionCookie struct {
	// Name is the cookie name.
	Name string
	// Value is the cookie value.
	Value string
}

// SplitSessionCookieResult is the result of SplitSessionCookie.
type SplitSessionCookieResult struct {
	// Cookies contains the cookies to write. The head cookie is the last one.
	Cookies []SessionCookie
	// StaleNames contains the names of the cookies to delete in the same
	// response.
	StaleNames []string
}

// SplitSessionCookie divides a sealed session into cookies that a browser can
// store. A browser does not store a cookie that is larger than 4096 bytes. A
// sealed session with a large access token (for example a token with many
// claims) can be larger.
//
// The parameter name is the cookie name of the session. The parameter value
// is the string that SealSession gives. The parameter existingNames contains
// the cookie names of the current request. The parameter maxTotalSize is the
// largest size that all cookies of the session can have together.
//
// The head cookie is the cookie with the name name. If the session fits in
// one cookie, Cookies contains only the head cookie, and its value is the
// sealed value. An application without this function writes the same cookie.
// If the session does not fit, Cookies contains the chunk cookies name_0,
// name_1 and so on, and then the head cookie. The head cookie then has the
// value chunks-N-T. N is the count of chunk cookies. T is the tag: the first
// 16 hexadecimal characters of the SHA-256 digest of the sealed value.
//
// StaleNames contains each name in existingNames that is a cookie name of the
// session and that is not in Cookies. A cookie name of the session is name, or
// name with "_" and one or more ASCII digits after it.
//
// The function reads no request and writes no response. It does not seal,
// unseal or verify a session. This example shows the write path with
// net/http. JoinSessionCookie shows how to get names from the request.
//
//	result, err := workos.SplitSessionCookie("wos-session", sealed, names, maxTotalSize)
//	if err != nil {
//		// Write no session cookie.
//		return err
//	}
//	for _, stale := range result.StaleNames {
//		http.SetCookie(w, &http.Cookie{Name: stale, Path: "/", MaxAge: -1, Secure: true})
//	}
//	for _, cookie := range result.Cookies {
//		http.SetCookie(w, &http.Cookie{
//			Name: cookie.Name, Value: cookie.Value,
//			Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
//		})
//	}
//
// # Sizes
//
// The size of a cookie is the size of its name, plus 1 for the "=", plus the
// size of its value. An ASCII letter, an ASCII digit, "-", "_" and "." have
// the size 1. Each other byte has the size 3, because a framework can write it
// in the percent-encoded form. Each cookie in Cookies has a size of at most
// DefaultMaxCookieSize. The total size is the sum of the cookie sizes, plus 2
// for each cookie after the first one. The 2 bytes are the "; " in the Cookie
// header.
//
// The size is an upper limit. http.SetCookie does not percent-encode a sealed
// value. For a sealed session, the size is thus about 6 percent larger than
// the bytes that http.SetCookie writes. Do not increase maxTotalSize to
// compensate.
//
// # Errors
//
// SplitSessionCookie gives an error and no result in these conditions:
//
//   - name is empty, or it has a character that is not an ASCII letter, an
//     ASCII digit or one of !#&'*+-.^_`|~
//   - value is empty, or it has a character that is not valid in a cookie
//     value
//   - value has the form chunks-N-T of a head cookie value
//   - the total size is larger than maxTotalSize
//   - the session needs more than 999 chunk cookies
//   - name is so long that a chunk cookie or the head cookie is larger than
//     DefaultMaxCookieSize
//
// If the function gives an error, write no session cookie. The browser then
// keeps the cookies of the earlier session, and JoinSessionCookie gives that
// earlier session on the next request. If the sealed session is from a new
// sign-in, delete the cookies that SessionCookieNames gives. The earlier
// session can be the session of a different user. In each other condition,
// the application has two alternatives. It can delete the cookies that
// SessionCookieNames gives, and the user must then sign in again. It can also
// keep the earlier session.
//
// # The value of maxTotalSize
//
// The function does not make the session smaller. The browser sends all
// cookies of the session in one Cookie request header. The server sends them
// in Set-Cookie response headers. A server and a proxy have limits for the
// size of these headers. If a request is larger than the limit, the server
// refuses it before the application runs. The application then cannot delete
// the cookies, and the user cannot sign in. Thus the application must give
// maxTotalSize. Use the smaller of these two numbers:
//
//   - The request limit. Start with the smallest limit of the server and of
//     each proxy for the request headers. Subtract the size of the other
//     request headers and of the other cookies. If the limit counts the full
//     header line, also subtract 10 bytes. The 10 bytes are the text
//     "Cookie: " and the line end. Subtract 2 bytes for the separator between
//     the session cookies and the other cookies.
//   - The response limit. Start with the smallest limit of the server and of
//     each proxy for the response headers. Subtract the size of the other
//     response headers. Subtract 174 bytes for each cookie of the session.
//     The 174 bytes are the text "Set-Cookie: ", the line end and 160 bytes
//     of cookie attributes. Each stale cookie that the application deletes
//     adds one more Set-Cookie line. A request with many cookie names of the
//     session can give many stale names.
//
// Get each limit from the configuration of the server or the proxy. Use the
// name of the setting and its default in the documentation of that version.
// For example, the server of net/http in Go 1.26 has the setting
// Server.MaxHeaderBytes for the request line and all request headers
// together. Its default is http.DefaultMaxHeaderBytes, which is 1 MB. With
// HTTP/2, that server counts the name, the value and 32 bytes for each
// header field. An HTTP/2 client can send each cookie as one header field.
// Do not use a number from a test request. That server can accept request
// headers that are larger than the setting. The http.Server type has no
// setting for the size of the response headers. A proxy or a load balancer
// between the browser and the application can have smaller limits.
//
// # What the application must do
//
// Delete each cookie in StaleNames in the same response that writes Cookies.
// The function counts only the cookies in Cookies. The deletion has two
// reasons. The first reason is the size. If stale chunk cookies stay, the next
// Cookie header can be larger than the limit of the server. The second reason
// is the earlier session. Stale chunk cookies can be a full copy of the
// earlier sealed session. If they stay and the browser later has the head
// cookie of that earlier session, JoinSessionCookie gives the earlier session.
//
// Write each cookie of the session with the same attributes (Path, Domain,
// Secure, HttpOnly, SameSite and lifetime). Delete a stale cookie with the
// same Path and Domain. A cookie whose name starts with "__Host-" or
// "__Secure-" also needs the Secure attribute in the deletion. Without that
// attribute, the browser ignores the deletion. The attributes of one cookie
// must fit in 160 bytes. If they are larger, use
// SplitSessionCookieWithMaxCookieSize and decrease the size by the difference.
//
// If the application encodes the cookie values, it must decode them with the
// same rule. JoinSessionCookie needs the decoded values.
//
// Do not use other cookies whose name is name with "_" and digits after it.
//
// # Deploy sequence
//
// An application version without these functions cannot read a session in
// chunk cookies. It reads the value of the head cookie as the sealed session,
// and that value is not a valid session. If the application has more than one
// instance, deploy in two steps:
//
//  1. Deploy a version that reads the session with JoinSessionCookie and that
//     writes the sealed session in one cookie, as before. When this version
//     writes that cookie, it deletes each other name that SessionCookieNames
//     gives. On logout, it deletes each name that SessionCookieNames gives.
//  2. When each instance runs that version, deploy the version that writes
//     the session with SplitSessionCookie.
//
// Roll back only to the version of step 1. An older version writes the head
// cookie and does not delete the chunk cookies. The Cookie header can then be
// larger than the limit of the server.
func SplitSessionCookie(name, value string, existingNames []string, maxTotalSize int) (*SplitSessionCookieResult, error) {
	return SplitSessionCookieWithMaxCookieSize(name, value, existingNames, maxTotalSize, DefaultMaxCookieSize)
}

// SplitSessionCookieWithMaxCookieSize is SplitSessionCookie with a different
// largest size for one cookie. SplitSessionCookie uses DefaultMaxCookieSize.
//
// Use a smaller maxCookieSize if the attributes of one cookie are larger than
// 160 bytes. The function also gives an error if maxCookieSize is too small
// for one chunk cookie or for the head cookie.
//
// A browser does not store a cookie that is larger than 4096 bytes. The
// function does not refuse a maxCookieSize above DefaultMaxCookieSize: it uses
// the number as it is.
func SplitSessionCookieWithMaxCookieSize(name, value string, existingNames []string, maxTotalSize, maxCookieSize int) (*SplitSessionCookieResult, error) {
	if !validSessionCookieName(name) {
		return nil, errors.New("workos: session cookie name is not valid")
	}
	if err := checkSessionCookieValue(value); err != nil {
		return nil, err
	}

	nameSize := sessionCookieSize(name)
	var cookies []SessionCookie
	if nameSize+1+sessionCookieSize(value) <= maxCookieSize {
		cookies = []SessionCookie{{Name: name, Value: value}}
	} else {
		for position := 0; position < len(value); {
			index := len(cookies)
			if index >= sessionCookieMaxChunks {
				return nil, fmt.Errorf("workos: session cookie needs more than %d chunks", sessionCookieMaxChunks)
			}
			chunkName := name + sessionCookieSeparator + strconv.Itoa(index)
			// The sum starts with the name and the "=", so that a
			// maxCookieSize that is negative gives no overflow.
			size := sessionCookieSize(chunkName) + 1
			end := position
			for end < len(value) {
				step := sessionCookieByteSize(value[end])
				if size+step > maxCookieSize {
					break
				}
				size += step
				end++
			}
			if end == position {
				return nil, fmt.Errorf("workos: max cookie size %d is too small for a chunk of the session cookie", maxCookieSize)
			}
			cookies = append(cookies, SessionCookie{Name: chunkName, Value: value[position:end]})
			position = end
		}
		marker := sessionCookieMarkerPrefix + strconv.Itoa(len(cookies)) + "-" + sessionCookieTag(value)
		if nameSize+1+sessionCookieSize(marker) > maxCookieSize {
			return nil, fmt.Errorf("workos: max cookie size %d is too small for the head of the session cookie", maxCookieSize)
		}
		cookies = append(cookies, SessionCookie{Name: name, Value: marker})
	}

	totalSize := 0
	written := make(map[string]struct{}, len(cookies))
	for i, cookie := range cookies {
		if i > 0 {
			totalSize += 2
		}
		totalSize += sessionCookieSize(cookie.Name) + 1 + sessionCookieSize(cookie.Value)
		written[cookie.Name] = struct{}{}
	}
	if totalSize > maxTotalSize {
		return nil, fmt.Errorf("workos: session cookies have the size %d, which is larger than the max total size %d", totalSize, maxTotalSize)
	}

	return &SplitSessionCookieResult{
		Cookies:    cookies,
		StaleNames: sessionCookieNames(name, existingNames, written),
	}, nil
}

// JoinSessionCookie gives the sealed session that the cookies of a request
// contain. It is the opposite of SplitSessionCookie.
//
// The parameter name is the cookie name of the session. The parameter cookies
// contains the cookies of the current request: cookie name to cookie value. If
// a name occurs two times in the request, use the first one, as r.Cookie does.
// A name can occur two times if the browser has cookies of the session with
// different Path or Domain attributes.
//
// The head cookie is the cookie with the name name. If the head cookie has a
// sealed value, the result is that value. Thus the function also reads the
// cookie of an application version without these functions. If the head
// cookie has the value chunks-N-T, the function reads the chunk cookies name_0
// to name_{N-1} and joins their values. It ignores chunk cookies with a higher
// index.
//
// The result is ("", false) in these conditions:
//
//   - name is not valid (refer to SplitSessionCookie)
//   - the head cookie is absent or empty
//   - a chunk cookie is absent or empty
//   - the joined value is not valid UTF-8
//   - the tag T is not equal to the tag of the joined value
//
// The content of cookies comes from the browser. The function does not panic
// for any content. It does not unseal or verify the result. Give the result to
// Client.AuthenticateSession, which verifies the access token of the session.
// A Session from NewSession does the same in its Authenticate method. The tag
// is not a signature. It only makes sure that the chunk cookies and the head
// cookie are of one session.
//
// Two responses to requests that the browser sent at the same time can leave
// cookies of two sessions. If the head cookie and its chunk cookies are then
// not of one session, the function gives ("", false). The user must then sign
// in again.
//
// This example shows the read path with net/http. http.SetCookie and r.Cookies
// do not change a sealed value.
//
//	cookies := map[string]string{}
//	var names []string
//	for _, cookie := range r.Cookies() {
//		if _, ok := cookies[cookie.Name]; !ok {
//			cookies[cookie.Name] = cookie.Value
//			names = append(names, cookie.Name)
//		}
//	}
//	sealed, ok := workos.JoinSessionCookie("wos-session", cookies)
//	if !ok {
//		// The request has no session.
//		return
//	}
//	result, err := client.AuthenticateSession(r.Context(), sealed, cookiePassword)
func JoinSessionCookie(name string, cookies map[string]string) (value string, ok bool) {
	if !validSessionCookieName(name) {
		return "", false
	}
	head := cookies[name]
	if head == "" {
		return "", false
	}
	count, tag, isMarker := parseSessionCookieMarker(head)
	if !isMarker {
		return head, true
	}

	parts := make([]string, count)
	size := 0
	for index := range parts {
		part := cookies[name+sessionCookieSeparator+strconv.Itoa(index)]
		if part == "" {
			return "", false
		}
		parts[index] = part
		size += len(part)
	}
	var builder strings.Builder
	builder.Grow(size)
	for _, part := range parts {
		builder.WriteString(part)
	}
	joined := builder.String()

	// The test is for the joined value: a character of more than one byte
	// can be in two chunks.
	if !utf8.ValidString(joined) {
		return "", false
	}
	if subtle.ConstantTimeCompare([]byte(sessionCookieTag(joined)), []byte(tag)) != 1 {
		return "", false
	}
	return joined, true
}

// SessionCookieNames gives the cookie names of the session that are in
// existingNames. Use it for a logout: delete each cookie that it gives.
//
// The parameter name is the cookie name of the session. The parameter
// existingNames contains the cookie names of the current request. A cookie
// name of the session is name, or name with "_" and one or more ASCII digits
// after it. The result has the sequence of existingNames, and it has each name
// one time.
//
// The result is nil if name is not valid (refer to SplitSessionCookie). The
// function does not panic for any content of existingNames.
//
// This example shows the logout with net/http. JoinSessionCookie shows how to
// get names from the request. Delete each cookie with the Path and the Domain
// that the application used when it wrote the cookie. A cookie whose name
// starts with "__Host-" or "__Secure-" also needs the Secure attribute in the
// deletion.
//
//	for _, stale := range workos.SessionCookieNames("wos-session", names) {
//		http.SetCookie(w, &http.Cookie{Name: stale, Path: "/", MaxAge: -1, Secure: true})
//	}
func SessionCookieNames(name string, existingNames []string) []string {
	if !validSessionCookieName(name) {
		return nil
	}
	return sessionCookieNames(name, existingNames, nil)
}

// sessionCookieNames gives each element of existingNames that is a cookie
// name of the session and that is not in written. It keeps the sequence of
// the first occurrence and gives each name one time.
func sessionCookieNames(name string, existingNames []string, written map[string]struct{}) []string {
	names := []string{}
	seen := map[string]struct{}{}
	for _, candidate := range existingNames {
		if !isSessionCookieName(name, candidate) {
			continue
		}
		if _, ok := written[candidate]; ok {
			continue
		}
		if _, ok := seen[candidate]; ok {
			continue
		}
		seen[candidate] = struct{}{}
		names = append(names, candidate)
	}
	return names
}

// isSessionCookieName tells if candidate is name, or name with "_" and one or
// more ASCII digits after it. The comparison is byte by byte.
func isSessionCookieName(name, candidate string) bool {
	if candidate == name {
		return true
	}
	rest, ok := strings.CutPrefix(candidate, name)
	if !ok || len(rest) < 2 || rest[:1] != sessionCookieSeparator {
		return false
	}
	for i := 1; i < len(rest); i++ {
		if rest[i] < '0' || rest[i] > '9' {
			return false
		}
	}
	return true
}

// validSessionCookieName tells if name is not empty and has only the
// cookie-name characters of RFC 6265 without "$" and "%".
func validSessionCookieName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		b := name[i]
		switch {
		case b >= 'a' && b <= 'z', b >= 'A' && b <= 'Z', b >= '0' && b <= '9':
		case strings.IndexByte("!#&'*+-.^_`|~", b) >= 0:
		default:
			return false
		}
	}
	return true
}

// checkSessionCookieValue gives an error if value is empty, or if it has a
// byte that is not a cookie-value character of RFC 6265. It also gives an
// error if value has the form of the head cookie value. The error text does
// not contain the value.
func checkSessionCookieValue(value string) error {
	if value == "" {
		return errors.New("workos: session cookie value is empty")
	}
	for i := 0; i < len(value); i++ {
		b := value[i]
		valid := b == 0x21 || (b >= 0x23 && b <= 0x2B) || (b >= 0x2D && b <= 0x3A) || (b >= 0x3C && b <= 0x5B) || (b >= 0x5D && b <= 0x7E)
		if !valid {
			return errors.New("workos: session cookie value has a character that is not valid in a cookie value")
		}
	}
	if _, _, isMarker := parseSessionCookieMarker(value); isMarker {
		return errors.New("workos: session cookie value has the form of the head cookie value")
	}
	return nil
}

// parseSessionCookieMarker reads the head cookie value chunks-N-T. N has 1 to
// 3 ASCII digits, and its first digit is not 0. T has 16 characters of 0 to 9
// and a to f. Each other text is not a marker.
func parseSessionCookieMarker(text string) (count int, tag string, ok bool) {
	rest, found := strings.CutPrefix(text, sessionCookieMarkerPrefix)
	if !found {
		return 0, "", false
	}
	digits, tag, found := strings.Cut(rest, "-")
	if !found || len(digits) < 1 || len(digits) > 3 || digits[0] == '0' {
		return 0, "", false
	}
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return 0, "", false
		}
		count = count*10 + int(digits[i]-'0')
	}
	if len(tag) != sessionCookieTagLength {
		return 0, "", false
	}
	for i := 0; i < len(tag); i++ {
		b := tag[i]
		if (b < '0' || b > '9') && (b < 'a' || b > 'f') {
			return 0, "", false
		}
	}
	return count, tag, true
}

// sessionCookieTag gives the first 16 hexadecimal characters of the SHA-256
// digest of value.
func sessionCookieTag(value string) string {
	digest := sha256.Sum256([]byte(value))
	return hex.EncodeToString(digest[:])[:sessionCookieTagLength]
}

// sessionCookieSize gives the sum of the sizes of the bytes of text.
func sessionCookieSize(text string) int {
	size := 0
	for i := 0; i < len(text); i++ {
		size += sessionCookieByteSize(text[i])
	}
	return size
}

// sessionCookieByteSize gives 1 for an ASCII letter, an ASCII digit, "-", "_"
// and ".". It gives 3 for each other byte: the size of the percent-encoded
// form.
func sessionCookieByteSize(b byte) int {
	switch {
	case b >= 'a' && b <= 'z', b >= 'A' && b <= 'Z', b >= '0' && b <= '9', b == '-', b == '_', b == '.':
		return 1
	}
	return 3
}
