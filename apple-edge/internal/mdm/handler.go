package mdm

import (
	"crypto/x509"
	"errors"
	"net/http"
	"strings"

	"github.com/micromdm/nanomdm/mdm"
	"github.com/micromdm/nanomdm/service"
)

// The HTTP layer of NanoMDM (http/mdm: CertExtractMdmSignatureMiddleware,
// CertVerifyMiddleware, CheckinHandler and CommandAndReportResultsHandler)
// reads the request body with io.ReadAll at two of its steps: two more
// copies of a body that serveMDM has already buffered within its limit and
// its large-body reservation, each grown by doubling (about 2.2 times the
// body allocated per copy, and one copy kept alive until the end of the
// request; lot FIX, AE-B0-R3). The layers below do the same steps, in the
// same order and with the same answers, on the buffered body (st.body),
// and hand it to NanoMDM's service functions, which decode it as before.

// mdmSignatureVerifier checks an Mdm-Signature header over a body and
// returns the signing certificate (cryptoutil.VerifyMdmSignature).
type mdmSignatureVerifier func(header string, body []byte) (*x509.Certificate, error)

// signatureLayer verifies the Mdm-Signature header over the buffered body
// and keeps the signer for the next layers. Without a header the request
// goes on without a certificate (certLayer refuses it); a header that does
// not verify gets 400, the stage staying "signature" for serveMDM.
func (s *Surface) signatureLayer(next http.Handler, verify mdmSignatureVerifier) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st := stateFrom(r.Context())
		if st == nil {
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}
		header := r.Header.Get("Mdm-Signature")
		if header == "" {
			s.nanoLog.Debug("msg", "empty Mdm-Signature header", "request_id", st.requestID)
			next.ServeHTTP(w, r)
			return
		}
		cert, err := verify(header, st.body)
		if err != nil {
			s.nanoLog.Info("msg", "verifying Mdm-Signature header", "request_id", st.requestID, "err", err)
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}
		st.cert = cert
		next.ServeHTTP(w, r)
	})
}

// certLayer checks the signer against the tenant of the URL (Verifier):
// 400 on refusal, never 401 (a device may unenroll on 401).
func (s *Surface) certLayer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st := stateFrom(r.Context())
		var cert *x509.Certificate
		if st != nil {
			cert = st.cert
		}
		if err := s.verifier.Verify(r.Context(), cert); err != nil {
			s.nanoLog.Info("msg", "error verifying MDM certificate", "err", err)
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// serviceHandler hands the buffered body to NanoMDM's service: a check-in
// message when checkinOnly or when the Content-Type says so, a command
// report otherwise (as CheckinAndCommandHandler decides).
func (s *Surface) serviceHandler(svc service.CheckinAndCommandService, checkinOnly bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st := stateFrom(r.Context())
		if st == nil {
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}
		// Query parameters are cleared by serveMDM: the request carries none.
		req := mdm.NewRequestWithContext(r.Context(), st.cert)
		what := "command report results"
		var out []byte
		var err error
		if checkinOnly || strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-apple-aspen-mdm-checkin") {
			what = "check-in request"
			out, err = service.CheckinRequest(svc, req, st.body)
		} else {
			out, err = service.CommandAndReportResultsRequest(svc, req, st.body)
		}
		if err != nil {
			status := http.StatusInternalServerError
			var statusErr *service.HTTPStatusError
			if errors.As(err, &statusErr) {
				status = statusErr.Status
				err = statusErr.Unwrap()
			}
			// A parse error carries the whole body: only its cause is logged.
			var parseErr *mdm.ParseError
			if errors.As(err, &parseErr) {
				err = parseErr.Unwrap()
			}
			s.nanoLog.Info("msg", what, "status", status, "request_id", st.requestID, "err", err)
			http.Error(w, http.StatusText(status), status)
			return
		}
		_, _ = w.Write(out)
	})
}
