package extensionhost

import (
	"errors"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/iam"
	"github.com/7K-Inari/inari-server/internal/types"
)

// SemanticProxy enforces exact ModelV2 extension invocation on the chi wildcard route.
type SemanticProxy struct {
	reg       Registry
	auth      authn.Validator
	semantic  authz.SemanticAuthorizer
	authModel *AuthModel
}

func NewSemanticProxy(reg Registry, validator authn.Validator, semantic authz.SemanticAuthorizer) (*SemanticProxy, error) {
	if reg == nil || validator == nil || semantic == nil {
		return nil, errors.New("extensionhost: semantic proxy dependencies are required")
	}
	return &SemanticProxy{reg: reg, auth: validator, semantic: semantic}, nil
}

func (p *SemanticProxy) WithAuthModel(model *AuthModel) *SemanticProxy {
	p.authModel = model
	return p
}

func (p *SemanticProxy) Mount(router chi.Router) {
	router.Handle("/api/extensions/{name}/*", p)
}

func (p *SemanticProxy) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	const prefix = "Bearer "
	raw := request.Header.Get("Authorization")
	if len(raw) <= len(prefix) || !strings.EqualFold(raw[:len(prefix)], prefix) {
		http.Error(writer, `{"detail":"missing or malformed authorization header"}`, http.StatusUnauthorized)
		return
	}
	identity, err := p.auth.Validate(request.Context(), raw[len(prefix):])
	if err != nil {
		http.Error(writer, `{"detail":"invalid token"}`, http.StatusUnauthorized)
		return
	}
	name := chi.URLParam(request, "name")
	extension, err := p.reg.GetByName(request.Context(), name)
	if err != nil {
		http.Error(writer, `{"detail":"extension not found"}`, http.StatusNotFound)
		return
	}
	if extension.State != types.ExtensionStateReady {
		http.Error(writer, `{"detail":"extension unavailable"}`, http.StatusBadGateway)
		return
	}
	if extension.OrgID == "" {
		writeProxyError(writer, http.StatusForbidden, "forbidden", codeInariFGADenied)
		return
	}
	resource, err := iam.StructuralResourceRef(extension.OrgID, "extension", extension.ID)
	if err != nil {
		http.Error(writer, `{"detail":"authorization check failed"}`, http.StatusInternalServerError)
		return
	}
	allowed, err := p.semantic.Check(request.Context(), authz.CheckRequest{
		OrgID: authz.OrgID(extension.OrgID), Subject: authz.Subject{OrgID: authz.OrgID(extension.OrgID), UserID: identity.Subject},
		Action: "extensions.extensions.invoke", Resource: resource,
	})
	if err != nil {
		http.Error(writer, `{"detail":"authorization check failed"}`, http.StatusInternalServerError)
		return
	}
	if !allowed {
		writeProxyError(writer, http.StatusForbidden, "forbidden", codeInariFGADenied)
		return
	}
	var resolved *ResolvedAuth
	if p.authModel != nil {
		resolved, err = p.authModel.Resolve(request.Context(), extension, identity, raw[len(prefix):])
		if err != nil {
			writeProxyAuthError(writer, err)
			return
		}
	}
	target, err := url.Parse(extension.Endpoint)
	if err != nil || target.Host == "" {
		http.Error(writer, `{"detail":"extension endpoint misconfigured"}`, http.StatusBadGateway)
		return
	}
	proxy := &httputil.ReverseProxy{
		Rewrite: func(out *httputil.ProxyRequest) {
			out.Out.URL.Scheme = target.Scheme
			out.Out.URL.Host = target.Host
			out.Out.URL.Path = strings.TrimPrefix(out.Out.URL.Path, "/api/extensions/"+name)
			if out.Out.URL.Path == "" {
				out.Out.URL.Path = "/"
			}
			out.Out.Host = target.Host
			for _, header := range strippedRequestHeaders {
				out.Out.Header.Del(header)
			}
			out.Out.Header.Set("X-Inari-User", identity.Subject)
			if extension.OrgID != "" {
				out.Out.Header.Set("X-Inari-Org", extension.OrgID)
			}
			if resolved != nil && resolved.DownstreamToken != "" {
				out.Out.Header.Set(HeaderDownstreamAuthorization, "Bearer "+resolved.DownstreamToken)
				out.Out.Header.Set(HeaderAuthMethod, string(resolved.Method))
			}
		},
		ErrorHandler: func(writer http.ResponseWriter, _ *http.Request, _ error) {
			http.Error(writer, `{"detail":"extension upstream unavailable"}`, http.StatusBadGateway)
		},
	}
	proxy.ServeHTTP(writer, request)
}
