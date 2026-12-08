// @oagen-ignore-file

package workos

// clientSecret returns the API key for a request that sends it as
// client_secret. The argument is the name of the calling method. Generated
// code calls clientSecret by this name and signature.
//
// A client with no API key gets "", and the caller leaves the field out of
// the request: a public client runs a PKCE flow that way.
func (c *Client) clientSecret(_ string) (string, error) {
	return c.apiKey, nil
}
