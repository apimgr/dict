package main

import (
	"net/url"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
)

func TestSetupWizardEnterActivatesCheckboxControls(t *testing.T) {
	model := setupWizardModel{focus: 2, configWritable: true}
	updated, _ := model.Update(tea.KeyPressMsg(tea.Key{Text: "enter"}))
	model = updated.(setupWizardModel)
	if !model.save {
		t.Fatal("Enter did not toggle the save checkbox")
	}

	model.focus = 3
	model.defaultAvailable = true
	updated, _ = model.Update(tea.KeyPressMsg(tea.Key{Text: "enter"}))
	model = updated.(setupWizardModel)
	if !model.setDefault {
		t.Fatal("Enter did not toggle the default-server checkbox")
	}
}

func TestSetupWizardShowsServerIdentityBeforeContinuing(t *testing.T) {
	server, err := url.Parse("https://dict.example")
	if err != nil {
		t.Fatal(err)
	}
	model := setupWizardModel{locale: "fr", complete: false}
	updated, _ := model.Update(setupWizardResult{server: server, name: "dict", version: "1.2.3"})
	model = updated.(setupWizardModel)
	if !model.complete || model.resultServer != server {
		t.Fatal("successful setup result was not retained")
	}
	if view := model.View().Content; !strings.Contains(view, "Connecté à dict (version 1.2.3).") || !strings.Contains(view, "Appuyez sur Entrée pour continuer.") {
		t.Fatalf("setup success view does not show server identity: %q", view)
	}
	updated, command := model.Update(tea.KeyPressMsg(tea.Key{Text: "enter"}))
	if command == nil || !updated.(setupWizardModel).complete {
		t.Fatal("Enter did not continue after successful setup")
	}
}
