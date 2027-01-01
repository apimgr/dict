package server

import (
	"bytes"
	"html/template"
)

type ownerTokenFormFields struct {
	CSRFToken string
}

type ownerTokenTemplateToken struct {
	Token        ownerTokenSummary
	Forms        ownerTokenTemplateTokenForms
	Expiry       string
	ExpiryChoice string
	ExpiryDate   string
}

type ownerTokenTemplateTokenForms struct {
	Reveal ownerTokenFormFields
	Rotate ownerTokenFormFields
	Update ownerTokenFormFields
	Revoke ownerTokenFormFields
}

type ownerTokensTemplateForms struct {
	NewToken      ownerTokenFormFields
	Restore       ownerTokenFormFields
	RestoreSaved  ownerTokenFormFields
	PrimaryReveal ownerTokenFormFields
	PrimaryRotate ownerTokenFormFields
	PrimaryRevoke ownerTokenFormFields
	Forget        ownerTokenFormFields
	CreateLinked  ownerTokenFormFields
}

type ownerTokensTemplateData struct {
	BaseURL           string
	Messages          map[string]string
	HasOwner          bool
	Operator          bool
	ResourceLabel     string
	NotDeletedMessage string
	Primary           ownerTokenSummary
	PrimaryLast4      string
	Linked            []ownerTokenTemplateToken
	MaxLinked         int
	LinkedCount       int
	ActiveLinkedCount int
	ResourceCount     int
	Forms             ownerTokensTemplateForms
	TodayUTC          string
	FlashNotice       string
	FlashError        string
	RevealedCard      string
	RevealedToken     string
}

var ownerTokensContentTemplate = template.Must(template.New("owner-tokens-content").Funcs(template.FuncMap{
	"path":       templatePath,
	"statusText": func(status string) string { return "tokens.status." + status },
}).Parse(`<div class="owner-tokens-page">
<header class="page-header owner-tokens-header"><a class="owner-tokens-back" href="{{path .BaseURL "/server/preferences"}}">{{index .Messages "tokens.back"}}</a><h1 class="page-title">{{index .Messages "tokens.title"}}</h1></header>
{{if .FlashNotice}}<p class="owner-tokens-notice" role="status">{{.FlashNotice}}</p>{{end}}
{{if .FlashError}}<p class="owner-tokens-error" role="alert">{{.FlashError}}</p>{{end}}
{{if not .HasOwner}}
<div class="owner-tokens-entry-grid">
<section class="section-card stack owner-token-entry-card" aria-labelledby="new-token-heading"><h2 class="section-card-title" id="new-token-heading">{{index .Messages "tokens.new.title"}}</h2><p class="text-muted">{{index .Messages "tokens.new.description"}}</p><form class="owner-token-form" action="{{path .BaseURL "/server/preferences/token/create"}}" method="post"><input type="hidden" name="csrf_token" value="{{.Forms.NewToken.CSRFToken}}"><button class="btn btn-primary" type="submit">{{index .Messages "tokens.new.submit"}}</button></form></section>
<section class="section-card stack owner-token-entry-card" aria-labelledby="restore-token-heading"><h2 class="section-card-title" id="restore-token-heading">{{index .Messages "tokens.restore.title"}}</h2><p class="text-muted">{{index .Messages "tokens.restore.description"}}</p><form class="owner-token-form" action="{{path .BaseURL "/server/preferences/token/restore"}}" method="post"><input type="hidden" name="csrf_token" value="{{.Forms.Restore.CSRFToken}}"><label for="restore-owner-token">{{index .Messages "tokens.restore.label"}}<input class="input api-token" id="restore-owner-token" name="token" type="password" autocomplete="off" required></label><button class="btn btn-primary" type="submit">{{index .Messages "tokens.restore.submit"}}</button></form></section>
</div>
{{else}}
<div class="owner-tokens-layout">
<div class="owner-tokens-primary-column">
<section class="section-card stack owner-token-primary" id="primary" aria-labelledby="primary-token-heading"><div class="owner-token-heading-row"><h2 class="section-card-title" id="primary-token-heading">{{index .Messages "tokens.primary.title"}}</h2><span class="owner-token-status owner-token-status-active">{{index .Messages "tokens.status.active"}}</span></div><div class="code-block owner-token-value"><code id="primary-token-value" class="copy-value api-token">{{if eq .RevealedCard "primary"}}{{.RevealedToken}}{{else}}{{.Primary.TokenMasked}}{{end}}</code>{{if eq .RevealedCard "primary"}}<button class="btn btn-secondary btn-sm" type="button" data-copy-target="primary-token-value" hidden>{{index .Messages "tokens.copy"}}</button><span class="visually-hidden" role="status" data-copy-status></span><p class="owner-token-once">{{index .Messages "tokens.shown_once"}}</p>{{end}}</div><p class="text-muted">{{index .Messages "tokens.primary.help"}} {{.ResourceLabel}}. {{index .Messages "tokens.primary.keep_private"}}</p>{{if not .Operator}}<div class="owner-token-actions"><form action="{{path .BaseURL "/server/preferences/token/reveal"}}" method="post"><input type="hidden" name="csrf_token" value="{{.Forms.PrimaryReveal.CSRFToken}}"><button class="btn btn-secondary" type="submit">{{index .Messages "tokens.reveal"}}</button></form><details class="owner-token-confirm"><summary class="btn btn-secondary">{{index .Messages "tokens.rotate"}}</summary><form action="{{path .BaseURL "/server/preferences/token/rotate"}}" method="post"><input type="hidden" name="csrf_token" value="{{.Forms.PrimaryRotate.CSRFToken}}"><p>{{index .Messages "tokens.rotate.confirm"}}</p><button class="btn btn-primary" type="submit">{{index .Messages "tokens.rotate.submit"}}</button></form></details></div>{{end}}</section>
<section class="section-card stack owner-token-create" id="create-linked" aria-labelledby="create-linked-heading"><h2 class="section-card-title" id="create-linked-heading">{{index .Messages "tokens.create.title"}}</h2><p class="text-muted">{{index .Messages "tokens.create.limit"}} {{.ActiveLinkedCount}} / {{.MaxLinked}}</p><form class="owner-token-create-form" action="{{path .BaseURL "/server/preferences/tokens"}}" method="post"><input type="hidden" name="csrf_token" value="{{.Forms.CreateLinked.CSRFToken}}"><label for="linked-token-name">{{index .Messages "tokens.name.label"}}<input class="input" id="linked-token-name" name="name" type="text" minlength="1" maxlength="64" autocomplete="off" required></label><p class="form-help">{{index .Messages "tokens.name.help"}}</p><label for="linked-token-scope">{{index .Messages "tokens.scope.label"}}<select class="input" id="linked-token-scope" name="scope"><option value="read-write" selected>{{index .Messages "tokens.scope.read_write"}}</option><option value="read">{{index .Messages "tokens.scope.read"}}</option></select></label><label for="linked-token-expiry">{{index .Messages "tokens.expiry.label"}}<select class="input" id="linked-token-expiry" name="expires"><option value="never" selected>{{index .Messages "tokens.expiry.never"}}</option><option value="7d">{{index .Messages "tokens.expiry.7d"}}</option><option value="30d">{{index .Messages "tokens.expiry.30d"}}</option><option value="90d">{{index .Messages "tokens.expiry.90d"}}</option><option value="1y">{{index .Messages "tokens.expiry.1y"}}</option><option value="custom">{{index .Messages "tokens.expiry.custom"}}</option></select></label><details class="owner-token-custom-date"><summary>{{index .Messages "tokens.expiry.custom_details"}}</summary><label for="linked-token-expires-on">{{index .Messages "tokens.expiry.expires_on"}}<input class="input" id="linked-token-expires-on" name="expires_on" type="date" min="{{.TodayUTC}}"></label></details><button class="btn btn-primary" type="submit">{{index .Messages "tokens.create.submit"}}</button></form></section>
<section class="section-card stack owner-token-browser" aria-labelledby="this-browser-heading"><div class="owner-token-heading-row"><h2 class="section-card-title" id="this-browser-heading">{{index .Messages "tokens.browser.title"}}</h2><details class="owner-token-confirm"><summary class="btn btn-ghost owner-token-danger-ghost">{{index .Messages "tokens.browser.forget"}}</summary><form action="{{path .BaseURL "/server/preferences/token/forget"}}" method="post"><input type="hidden" name="csrf_token" value="{{.Forms.Forget.CSRFToken}}"><p>{{index .Messages "tokens.browser.forget_confirm"}}</p><button class="btn btn-secondary" type="submit">{{index .Messages "tokens.browser.forget_submit"}}</button></form></details></div><p class="text-muted">{{index .Messages "tokens.browser.saved"}}</p><p class="text-muted">{{.NotDeletedMessage}}</p><details class="owner-token-restore-saved"><summary>{{index .Messages "tokens.restore.title"}}</summary><p class="text-muted">{{index .Messages "tokens.restore.link_warning"}}</p><form class="owner-token-form" action="{{path .BaseURL "/server/preferences/token/restore"}}" method="post"><input type="hidden" name="csrf_token" value="{{.Forms.RestoreSaved.CSRFToken}}"><label for="restore-saved-owner-token">{{index .Messages "tokens.restore.label"}}<input class="input api-token" id="restore-saved-owner-token" name="token" type="password" autocomplete="off" required></label><button class="btn btn-secondary" type="submit">{{index .Messages "tokens.restore.submit"}}</button></form></details></section>
<section class="section-card stack owner-token-danger-card" aria-labelledby="revoke-primary-heading"><h2 class="section-card-title" id="revoke-primary-heading">{{index .Messages "tokens.primary.revoke.title"}}</h2><p class="text-muted">{{.LinkedCount}} {{index .Messages "tokens.primary.revoke.linked_count"}} {{.ResourceCount}} {{.ResourceLabel}} {{index .Messages "tokens.primary.revoke.resource_note"}}</p>{{if not .Operator}}<details class="owner-token-confirm owner-token-confirm-danger"><summary class="btn btn-danger">{{index .Messages "tokens.primary.revoke.open"}}</summary><form action="{{path .BaseURL "/server/preferences/token/revoke"}}" method="post"><input type="hidden" name="csrf_token" value="{{.Forms.PrimaryRevoke.CSRFToken}}"><label for="confirm-primary-token">{{index .Messages "tokens.primary.revoke.confirm"}} {{.PrimaryLast4}}<input class="input" id="confirm-primary-token" name="confirm" type="text" minlength="4" maxlength="4" autocomplete="off" required></label><button class="btn btn-danger" type="submit">{{index .Messages "tokens.primary.revoke.submit"}}</button></form></details>{{end}}</section>
</div>
<section class="section-card stack owner-token-linked" id="linked-tokens" aria-labelledby="linked-tokens-heading"><div class="owner-token-heading-row"><h2 class="section-card-title" id="linked-tokens-heading">{{index .Messages "tokens.linked.title"}}</h2><span class="owner-token-count">{{.LinkedCount}}</span></div>{{if .Linked}}<ul class="owner-token-list">{{range .Linked}}<li class="owner-token-item" id="token-{{.Token.ID}}"><div class="owner-token-heading-row"><h3>{{.Token.Name}}</h3><span class="owner-token-status owner-token-status-{{.Token.Status}}">{{index $.Messages (statusText .Token.Status)}}</span></div><div class="code-block owner-token-value"><code id="token-value-{{.Token.ID}}" class="copy-value api-token">{{if eq $.RevealedCard .Token.ID}}{{$.RevealedToken}}{{else}}{{.Token.TokenMasked}}{{end}}</code>{{if eq $.RevealedCard .Token.ID}}<button class="btn btn-secondary btn-sm" type="button" data-copy-target="token-value-{{.Token.ID}}" hidden>{{index $.Messages "tokens.copy"}}</button><span class="visually-hidden" role="status" data-copy-status></span><p class="owner-token-once">{{index $.Messages "tokens.shown_once"}}</p>{{end}}</div><dl class="owner-token-metadata"><dt>{{index $.Messages "tokens.created"}}</dt><dd>{{.Token.CreatedAt}}</dd><dt>{{index $.Messages "tokens.last_used"}}</dt><dd>{{if .Token.LastUsedAt}}{{.Token.LastUsedAt}}{{else}}{{index $.Messages "tokens.never"}}{{end}}</dd><dt>{{index $.Messages "tokens.expires"}}</dt><dd>{{if .Expiry}}{{.Expiry}}{{else}}{{index $.Messages "tokens.expiry.never"}}{{end}}</dd></dl><div class="owner-token-actions"><form action="{{path $.BaseURL (printf "/server/preferences/tokens/%s/reveal" .Token.ID)}}" method="post"><input type="hidden" name="csrf_token" value="{{.Forms.Reveal.CSRFToken}}"><button class="btn btn-secondary" type="submit">{{index $.Messages "tokens.reveal"}}</button></form><details class="owner-token-confirm"><summary class="btn btn-secondary">{{index $.Messages "tokens.rotate"}}</summary><form action="{{path $.BaseURL (printf "/server/preferences/tokens/%s/rotate" .Token.ID)}}" method="post"><input type="hidden" name="csrf_token" value="{{.Forms.Rotate.CSRFToken}}"><p>{{index $.Messages "tokens.rotate.confirm"}}</p><button class="btn btn-primary" type="submit">{{index $.Messages "tokens.rotate.submit"}}</button></form></details><details class="owner-token-edit"><summary class="btn btn-secondary">{{index $.Messages "tokens.edit"}}</summary><form class="owner-token-edit-form" action="{{path $.BaseURL (printf "/server/preferences/tokens/%s/update" .Token.ID)}}" method="post"><input type="hidden" name="csrf_token" value="{{.Forms.Update.CSRFToken}}"><label for="token-name-{{.Token.ID}}">{{index $.Messages "tokens.name.label"}}<input class="input" id="token-name-{{.Token.ID}}" name="name" type="text" minlength="1" maxlength="64" value="{{.Token.Name}}" required></label><label for="token-expiry-{{.Token.ID}}">{{index $.Messages "tokens.expiry.label"}}<select class="input" id="token-expiry-{{.Token.ID}}" name="expires"><option value="never"{{if eq .ExpiryChoice "never"}} selected{{end}}>{{index $.Messages "tokens.expiry.never"}}</option><option value="7d"{{if eq .ExpiryChoice "7d"}} selected{{end}}>{{index $.Messages "tokens.expiry.7d"}}</option><option value="30d"{{if eq .ExpiryChoice "30d"}} selected{{end}}>{{index $.Messages "tokens.expiry.30d"}}</option><option value="90d"{{if eq .ExpiryChoice "90d"}} selected{{end}}>{{index $.Messages "tokens.expiry.90d"}}</option><option value="1y"{{if eq .ExpiryChoice "1y"}} selected{{end}}>{{index $.Messages "tokens.expiry.1y"}}</option><option value="custom"{{if eq .ExpiryChoice "custom"}} selected{{end}}>{{index $.Messages "tokens.expiry.custom"}}</option></select></label><details class="owner-token-custom-date"><summary>{{index $.Messages "tokens.expiry.custom_details"}}</summary><label for="token-expires-on-{{.Token.ID}}">{{index $.Messages "tokens.expiry.expires_on"}}<input class="input" id="token-expires-on-{{.Token.ID}}" name="expires_on" type="date" min="{{$.TodayUTC}}" value="{{.ExpiryDate}}"></label></details><button class="btn btn-primary" type="submit">{{index $.Messages "tokens.edit.save"}}</button></form></details><details class="owner-token-confirm owner-token-confirm-danger"><summary class="btn btn-danger">{{index $.Messages "tokens.revoke"}}</summary><form action="{{path $.BaseURL (printf "/server/preferences/tokens/%s/revoke" .Token.ID)}}" method="post"><input type="hidden" name="csrf_token" value="{{.Forms.Revoke.CSRFToken}}"><p>{{index $.Messages "tokens.revoke.confirm"}}</p><button class="btn btn-danger" type="submit">{{index $.Messages "tokens.revoke.submit"}}</button></form></details></div></li>{{end}}</ul>{{else}}<div class="owner-token-empty"><h3>{{index .Messages "tokens.linked.empty.title"}}</h3><p class="text-muted">{{index .Messages "tokens.linked.empty.hint"}}</p></div>{{end}}</section>
</div>
{{end}}
</div>`))

func renderOwnerTokensContent(data ownerTokensTemplateData) (template.HTML, error) {
	var output bytes.Buffer
	if err := ownerTokensContentTemplate.Execute(&output, data); err != nil {
		return "", err
	}
	return template.HTML(output.String()), nil
}
