// Package api is the HTTP interface of a receiver, HIGH-DROP or LOW-DROP
// (docs/ACCEPTANCE.md section 7): who may ask what, the two uploads and the
// list of receipts. It is served behind internal/crypto/mtls, which
// authenticates the client and says which role it has.
//
// Everything fails closed. A request that is not exactly one a role may make is
// answered 403 before anything else is looked at. A package is collected only
// after every check of its signed manifest, its route and its size, and only
// what is durably stored is reported. A fault of the receiver's own answers 500
// and claims nothing.
//
// An answer says what this receiver did with an upload. It is not a receipt,
// and nothing here means that a package was delivered.
package api

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts"
	"github.com/bearyjd/secure-transfer-platform/internal/storage"
)

// The roles of a receiver's clients.
const (
	Gateway    = "gateway"
	Promotion  = "promotion"
	Management = "management"
)

// The paths of the interface.
const (
	directPath    = "/v1/ingest/direct"
	promotionPath = "/v1/ingest/promotion"
	receiptsPath  = "/v1/receipts"
)

// The reason codes of the interface that are not the contract's.
const (
	forbidden        = "FORBIDDEN"
	lengthRequired   = "LENGTH_REQUIRED"
	unsupportedMedia = "UNSUPPORTED_MEDIA_TYPE"
	tooLarge         = "TOO_LARGE"
	incomplete       = "INCOMPLETE"
	wrongRoute       = "WRONG_ROUTE"
	overLimit        = "PACKAGE_OVER_LIMIT"
	conflict         = "CONFLICT"
	busy             = "BUSY"
	fault            = "INTERNAL"
)

const (
	// ingestSlots is how many uploads are held in memory at once. Each role
	// that uploads has its own share of them, so that one role cannot keep
	// another out: HIGH-DROP gives its two roles half each, and LOW-DROP gives
	// the gateway all of them. A further upload of a role is answered 503 BUSY
	// and nothing of it is read.
	ingestSlots = 4
	// bodyTimeout is how long an upload's body may take to arrive.
	bodyTimeout = 5 * time.Minute
	// drainTimeout is how long is spent on what is left of a body after the
	// answer.
	drainTimeout = 5 * time.Second
	// answerTimeout is how long writing an answer may take.
	answerTimeout = time.Minute
)

// Config is what a receiver is made of. All of it is trusted: it comes from the
// receiver's own files and flags, never from a request.
type Config struct {
	// ApplianceID is the receiver's own, written into its receipts and
	// required as a promotion's destination.
	ApplianceID string
	// Collection is HIGH for HIGH-DROP and LOW for LOW-DROP. It is the only
	// route collected directly.
	Collection string
	// MaxPackageSize is the configured transfer limit (D-08).
	MaxPackageSize uint64
	// SigningKey is the receipt key of this collection.
	SigningKey crypto.SigningKey
	// Manifest holds the keys trusted for manifest-signing.
	Manifest wire.KeySet
	// Bundle is what HIGH-DROP checks a bundle against, and nil at LOW-DROP,
	// which takes none.
	Bundle *receipts.BundleTrust
	Store  *storage.Store
	// Outbox is LOW-DROP's promotion outbox, and nil at HIGH-DROP.
	Outbox *storage.Outbox
	// Role names the role of a request's authenticated client:
	// mtls.Role.
	Role func(*http.Request) (string, bool)
	// Now is the time of the checks, in seconds since 1970.
	Now func() (uint64, error)
	// Clock is the system's clock, for the deadlines of connections.
	Clock func() time.Time
	// Random fills the identifiers of audit events.
	Random io.Reader
	// Report is given the faults of the receiver's own. They hold no package
	// content and no key.
	Report func(error)
}

type receiver struct {
	Config
	// The upload slots of each role. LOW-DROP takes no promotion.
	directSlots, promotionSlots chan struct{}
}

// New returns the handler of a receiver. It refuses a configuration that is not
// whole, or that mixes the two drops.
func New(c Config) (http.Handler, error) {
	whole := c.ApplianceID != "" && c.MaxPackageSize >= 1 && c.MaxPackageSize <= wire.ParserCeiling &&
		c.Store != nil && c.Role != nil && c.Now != nil && c.Clock != nil && c.Random != nil && c.Report != nil
	switch {
	case !whole:
		return nil, errors.New("api: the configuration is not whole")
	case c.Collection == receipts.High && c.Bundle != nil && c.Outbox == nil &&
		c.Bundle.Destination == c.ApplianceID:
	case c.Collection == receipts.Low && c.Bundle == nil && c.Outbox != nil:
	default:
		return nil, errors.New("api: the configuration is of neither HIGH-DROP nor LOW-DROP")
	}
	share := ingestSlots
	if c.Bundle != nil {
		share = ingestSlots / 2
	}
	return &receiver{
		Config: c, directSlots: make(chan struct{}, share), promotionSlots: make(chan struct{}, share),
	}, nil
}

// ServeHTTP answers one request. It compares the request line as it was sent:
// nothing is cleaned, decoded or redirected.
func (s *receiver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// An answer does not wait for a body that is not going to be read.
	control := http.NewResponseController(w)
	if err := control.EnableFullDuplex(); err != nil && !errors.Is(err, http.ErrNotSupported) {
		s.Report(fmt.Errorf("api: full duplex: %w", err))
	}
	role, ok := s.Role(r)
	switch {
	case !ok:
	case role == Gateway && r.Method == http.MethodPost && r.RequestURI == directPath:
		s.upload(w, r, "application/octet-stream", wire.ParserCeiling, s.directSlots, s.direct)
		return
	case role == Promotion && s.Bundle != nil && r.Method == http.MethodPost && r.RequestURI == promotionPath:
		s.upload(w, r, "application/cbor", receipts.BundleLimit, s.promotionSlots, s.promoted)
		return
	case role == Management && r.Method == http.MethodGet && r.RequestURI == receiptsPath:
		s.list(w, "")
		return
	case role == Management && r.Method == http.MethodGet:
		if text, found := strings.CutPrefix(r.RequestURI, receiptsPath+"/"); found {
			if id, err := receipts.ParseID(text); err == nil {
				s.list(w, id.String())
				return
			}
		}
	}
	s.refuse(w, http.StatusForbidden, forbidden)
}

// answer is the body of an answer to an upload.
type answer struct {
	status int
	body   map[string]any
}

func refusal(status int, code string) answer {
	return answer{status: status, body: map[string]any{"code": code}}
}

func (s *receiver) refuse(w http.ResponseWriter, status int, code string) {
	s.write(w, refusal(status, code))
}

func (s *receiver) write(w http.ResponseWriter, a answer) {
	body, err := json.Marshal(a.body)
	if err != nil {
		s.Report(fmt.Errorf("api: answer: %w", err))
		panic(http.ErrAbortHandler) // no answer claims nothing
	}
	control := http.NewResponseController(w)
	if err := control.SetWriteDeadline(s.Clock().Add(answerTimeout)); err != nil &&
		!errors.Is(err, http.ErrNotSupported) {
		s.Report(fmt.Errorf("api: write deadline: %w", err))
	}
	header := w.Header()
	header.Set("Content-Type", "application/json")
	header.Set("Content-Length", strconv.Itoa(len(body)))
	header.Set("Connection", "close")
	w.WriteHeader(a.status)
	if _, err := w.Write(body); err != nil && !errors.Is(err, http.ErrBodyNotAllowed) {
		s.Report(fmt.Errorf("api: write the answer: %w", err))
	}
	// What is left of a body is given little time.
	if err := control.SetReadDeadline(s.Clock().Add(drainTimeout)); err != nil &&
		!errors.Is(err, http.ErrNotSupported) {
		s.Report(fmt.Errorf("api: read deadline: %w", err))
	}
}

// upload runs steps 1 to 4 of an upload, which are the same at both paths, and
// hands the whole body to process. It takes one of slots, those of the role that
// asks, for as long as the body is held.
func (s *receiver) upload(w http.ResponseWriter, r *http.Request, mediaType string, ceiling int64,
	slots chan struct{}, process func(body []byte) (answer, error)) {
	switch {
	case len(r.Header.Values("Content-Length")) == 0 || len(r.TransferEncoding) != 0 || r.ContentLength < 0:
		s.refuse(w, http.StatusLengthRequired, lengthRequired)
		return
	case !slices.Equal(r.Header.Values("Content-Type"), []string{mediaType}) ||
		len(r.Header.Values("Content-Encoding")) != 0:
		s.refuse(w, http.StatusUnsupportedMediaType, unsupportedMedia)
		return
	case r.ContentLength > ceiling:
		s.refuse(w, http.StatusRequestEntityTooLarge, tooLarge)
		return
	}
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	default:
		s.refuse(w, http.StatusServiceUnavailable, busy)
		return
	}
	// Without a deadline a body that never ends would keep its slot.
	if err := http.NewResponseController(w).SetReadDeadline(s.Clock().Add(bodyTimeout)); err != nil &&
		!errors.Is(err, http.ErrNotSupported) {
		s.Report(fmt.Errorf("api: read deadline: %w", err))
		s.refuse(w, http.StatusInternalServerError, fault)
		return
	}
	body := make([]byte, r.ContentLength)
	if _, err := io.ReadFull(r.Body, body); err != nil {
		s.refuse(w, http.StatusBadRequest, incomplete)
		return
	}
	result, err := process(body)
	if err != nil {
		s.Report(err)
		s.refuse(w, http.StatusInternalServerError, fault)
		return
	}
	s.write(w, result)
}

// list answers a question for receipts: those of one id, or all.
func (s *receiver) list(w http.ResponseWriter, id string) {
	envelopes, err := s.Store.Receipts(id)
	if err != nil {
		s.Report(fmt.Errorf("api: receipts: %w", err))
		s.refuse(w, http.StatusInternalServerError, fault)
		return
	}
	encoded := make([]string, len(envelopes))
	for i, envelope := range envelopes {
		encoded[i] = base64.StdEncoding.EncodeToString(envelope)
	}
	s.write(w, answer{status: http.StatusOK, body: map[string]any{"receipts": encoded}})
}

// upload is a package that is being taken in, with what its receipt says.
type upload struct {
	stored   storage.Package
	manifest receipts.Manifest
	receipt  receipts.Receipt
}

// prepare computes what is stored of a package and the receipt of it, all but
// its outcome. The time is that of this check.
func (s *receiver) prepare(pkg []byte, m receipts.Manifest, promotion *crypto.Digest) (upload, error) {
	digest, err := crypto.Sum(pkg)
	if err != nil {
		return upload{}, fmt.Errorf("api: package digest: %w", err)
	}
	now, err := s.Now()
	if err != nil {
		return upload{}, fmt.Errorf("api: time: %w", err)
	}
	ingest := receipts.Direct
	if promotion != nil {
		ingest = receipts.Promoted
	}
	return upload{
		stored: storage.Package{
			TransferID: m.TransferID.String(), Bytes: pkg,
			Digest: hex.EncodeToString(digest[:]), Manifest: hex.EncodeToString(m.Digest[:]),
		},
		manifest: m,
		receipt: receipts.Receipt{
			TransferID: m.TransferID, Receiver: s.ApplianceID, Collection: s.Collection, Ingest: ingest,
			OriginalRoute: m.Route, AuthorizationDigest: m.AuthorizationDigest, ManifestDigest: m.Digest,
			CiphertextDigest: m.CiphertextDigest, ReceivedAt: now, PromotionDigest: promotion,
		},
	}, nil
}

func (s *receiver) sign(r receipts.Receipt, outcome, reason string) ([]byte, error) {
	r.Outcome, r.Reason = outcome, reason
	return receipts.SignReceipt(r, s.SigningKey)
}

// commit stores a package that passed every check and signs the receipt of what
// became of it. At LOW-DROP the outbox entry of a collected package is there
// before this returns.
func (s *receiver) commit(u upload) (storage.Outcome, error) {
	outcome, collected, err := s.Store.Commit(u.stored, func(o storage.Outcome) ([]byte, error) {
		switch o {
		case storage.Collected:
			return s.sign(u.receipt, receipts.Collected, "")
		case storage.Duplicate:
			return s.sign(u.receipt, receipts.Duplicate, "")
		case storage.Conflict:
			return s.sign(u.receipt, receipts.Quarantined, conflict)
		default:
			return nil, fmt.Errorf("api: unknown outcome %d", o)
		}
	})
	if err != nil {
		return 0, fmt.Errorf("api: commit: %w", err)
	}
	if s.Outbox != nil && outcome != storage.Conflict {
		if err := s.Outbox.Put(u.stored.TransferID, u.stored.Bytes, collected); err != nil {
			return 0, fmt.Errorf("api: outbox: %w", err)
		}
	}
	return outcome, nil
}

// direct runs steps 5 to 8 of POST /v1/ingest/direct on a whole body.
func (s *receiver) direct(body []byte) (answer, error) {
	pkg, err := receipts.OpenPackage(body, s.Manifest) // step 5
	manifest := pkg.Manifest
	mismatched := false
	if err != nil {
		code, ok := wire.CodeOf(err)
		if !ok {
			return answer{}, fmt.Errorf("api: package: %w", err)
		}
		// Only a package whose one fault is its ciphertext, and that would
		// pass steps 6 and 7, is held; every other failure is refused.
		mismatch, found := receipts.MismatchOf(err)
		if !found || mismatch.Manifest.Route != s.Collection || uint64(len(body)) > s.MaxPackageSize {
			var id *receipts.ID
			if found {
				id = &mismatch.Manifest.TransferID
			}
			return s.rejected(receipts.EventTransferFailed, id, http.StatusUnprocessableEntity, string(code))
		}
		manifest, mismatched = mismatch.Manifest, true
	}
	switch { // steps 6 and 7
	case manifest.Route != s.Collection:
		return s.rejected(receipts.EventWrongRoute, &manifest.TransferID, http.StatusUnprocessableEntity, wrongRoute)
	case uint64(len(body)) > s.MaxPackageSize:
		return s.rejected(receipts.EventTransferFailed, &manifest.TransferID,
			http.StatusRequestEntityTooLarge, overLimit)
	}
	u, err := s.prepare(body, manifest, nil)
	if err != nil {
		return answer{}, err
	}
	quarantined := func(code string) answer {
		return answer{status: http.StatusConflict, body: map[string]any{
			"result": receipts.Quarantined, "transfer_id": u.stored.TransferID,
			"package_digest": u.stored.Digest, "code": code,
		}}
	}
	if mismatched {
		code := string(wire.Inconsistent)
		envelope, err := s.sign(u.receipt, receipts.Quarantined, code)
		if err == nil {
			err = s.Store.Hold(u.stored, envelope)
		}
		if err != nil {
			return answer{}, fmt.Errorf("api: quarantine: %w", err)
		}
		return quarantined(code), nil
	}
	outcome, err := s.commit(u) // step 8
	if err != nil {
		return answer{}, err
	}
	var result string
	switch outcome {
	case storage.Collected:
		result = receipts.Collected
	case storage.Duplicate:
		result = receipts.Duplicate
	case storage.Conflict:
		return quarantined(conflict), nil
	default:
		return answer{}, fmt.Errorf("api: unknown outcome %d", outcome)
	}
	return answer{status: http.StatusOK, body: map[string]any{
		"result": result, "transfer_id": u.stored.TransferID, "package_digest": u.stored.Digest,
	}}, nil
}

// promoted runs steps 5 to 8 of POST /v1/ingest/promotion on a whole body.
// Whatever a bundle that passes turns out to be, it is answered alike: LOW
// learns nothing of what HIGH holds.
func (s *receiver) promoted(body []byte) (answer, error) {
	failed := func(id *receipts.ID, status int, code string) (answer, error) {
		return s.rejected(receipts.EventPromotionFailed, id, status, code)
	}
	bundle, err := receipts.ParseBundle(body) // step 5
	var checked receipts.Checked
	if err == nil {
		checked, err = receipts.CheckBundle(bundle, *s.Bundle) // step 6
	}
	if err != nil {
		code, ok := wire.CodeOf(err)
		if !ok {
			return answer{}, fmt.Errorf("api: bundle: %w", err)
		}
		return failed(nil, http.StatusUnprocessableEntity, string(code))
	}
	m := checked.Manifest
	switch { // steps 7 and 8
	case !slices.Contains(m.Recipients, receipts.High):
		return failed(&m.TransferID, http.StatusUnprocessableEntity, string(receipts.NotEligible))
	case uint64(len(bundle.Package)) > s.MaxPackageSize:
		return failed(&m.TransferID, http.StatusRequestEntityTooLarge, overLimit)
	}
	u, err := s.prepare(bundle.Package, m, &checked.PromotionDigest)
	if err != nil {
		return answer{}, err
	}
	if _, err := s.commit(u); err != nil {
		return answer{}, err
	}
	return answer{status: http.StatusOK, body: map[string]any{
		"result": "RECEIVED", "transfer_id": u.stored.TransferID, "package_digest": u.stored.Digest,
	}}, nil
}

// rejected records the audit event of an upload that is not taken, and returns
// its refusal. Nothing of the upload is kept.
func (s *receiver) rejected(event string, id *receipts.ID, status int, code string) (answer, error) {
	now, err := s.Now()
	if err != nil {
		return answer{}, fmt.Errorf("api: time: %w", err)
	}
	err = s.Store.Audit(func(sequence uint64) ([]byte, error) {
		return receipts.EncodeLocalEvent(receipts.LocalEvent{
			Appliance: s.ApplianceID, Sequence: sequence, OccurredAt: now, Event: event,
			TransferID: id, Reason: code,
		}, s.Random)
	})
	if err != nil {
		return answer{}, fmt.Errorf("api: audit: %w", err)
	}
	return refusal(status, code), nil
}
