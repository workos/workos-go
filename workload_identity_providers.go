// @oagen-ignore-file

package workos

import (
	"context"
	"fmt"
	"os"
	"strings"
)

// IdentityTokenProvider returns the workload's identity token: the JWT that
// workload identity credentials exchange for a WorkOS access token.
//
// audience is the audience the token must carry. The credentials derive it
// from the client ID, as WorkOS does: "urn:workos:client:<client_id>". A
// provider that asks a platform for a token requests it for this audience. A
// provider that only reads a token, as TokenFileProvider does, ignores it.
//
// It is called again for every exchange attempt, so it may return a new token
// each time; returning the same one is fine. It should honor ctx, which
// carries the deadline of the exchange: a call still running at the deadline
// is abandoned and its result discarded. The provider can then be called
// again while the abandoned call is still running, so it must be safe for
// concurrent calls. It must not put the token in an error.
//
// Any function with this signature is a provider. TokenFileProvider and
// TokenEnvProvider cover the common cases, and the modules under
// github.com/workos/workos-go/workloadidentity provide one for GitHub
// Actions, Google Cloud and AWS.
type IdentityTokenProvider func(ctx context.Context, audience string) (string, error)

// TokenFileProvider returns a provider that reads the identity token from a
// file that another process writes, such as a sidecar or an earlier CI step
// that fetches a new token. The file is read again on every call, so a new
// token is picked up, and surrounding whitespace is trimmed. A missing or
// empty file is an error.
//
// The provider does not use the audience it is called with. The process that
// writes the file must request the token for the audience of the client,
// "urn:workos:client:<client_id>".
func TokenFileProvider(path string) IdentityTokenProvider {
	return func(context.Context, string) (string, error) {
		data, err := os.ReadFile(path)
		if err != nil {
			return "", fmt.Errorf("workos: reading the identity token file: %w", err)
		}
		token := strings.TrimSpace(string(data))
		if token == "" {
			return "", fmt.Errorf("workos: the identity token file %s is empty", path)
		}
		return token, nil
	}
}

// TokenEnvProvider returns a provider that reads the identity token from an
// environment variable. The variable is read again on every call, and
// surrounding whitespace is trimmed. An unset or empty variable is an error.
//
// The provider does not use the audience it is called with. The process that
// sets the variable must request the token for the audience of the client,
// "urn:workos:client:<client_id>".
func TokenEnvProvider(name string) IdentityTokenProvider {
	return func(context.Context, string) (string, error) {
		token := strings.TrimSpace(os.Getenv(name))
		if token == "" {
			return "", fmt.Errorf("workos: the environment variable %s is not set or is empty", name)
		}
		return token, nil
	}
}
