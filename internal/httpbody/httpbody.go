// Package httpbody keeps every response body this module reads bounded by its
// request's context.
package httpbody

import "net/http"

// DropSwitched closes the connection behind a 101 Switching Protocols and
// leaves an empty body in its place; any other response is untouched.
//
// net/http hands a protocol switch over as a response whose Body IS the raw
// connection, and from then on the request's context no longer closes it. A
// server that answers 101 and says nothing therefore held any read of that body
// for as long as it liked, past every deadline. Nothing in this module asks for
// an upgrade, so a 101 is never an answer: the callers' status checks report it
// as the failure it is, and there is nothing in its body to read.
//
// Call it on every response before the body is read.
func DropSwitched(resp *http.Response) {
	if resp.StatusCode != http.StatusSwitchingProtocols {
		return
	}
	resp.Body.Close()
	resp.Body = http.NoBody
}
