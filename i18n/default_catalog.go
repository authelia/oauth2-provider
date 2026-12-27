// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package i18n

import (
	"net/http"
	"slices"

	"golang.org/x/text/language"
	"golang.org/x/text/message"

	"authelia.com/provider/oauth2/internal/consts"
)

// DefaultMessage is a single message in the locale bundle
// identified by 'ID'.
type DefaultMessage struct {
	ID               string `json:"id"`
	FormattedMessage string `json:"msg"`
}

// DefaultLocaleBundle is a bundle of messages for the specified
// locale. The language tag can be arbitrary to allow for
// unsupported/unknown languages used by custom clients.
type DefaultLocaleBundle struct {
	LangTag  string            `json:"lang"`
	Messages []*DefaultMessage `json:"messages"`
}

type defaultMessageCatalog struct {
	Bundles []*DefaultLocaleBundle

	matcher language.Matcher
}

// NewDefaultMessageCatalog returns a MessageCatalog for the given bundles. Each bundle is initialized, and an error
// from initializing a bundle is ignored.
func NewDefaultMessageCatalog(bundles []*DefaultLocaleBundle) MessageCatalog {
	c := &defaultMessageCatalog{
		Bundles: bundles,
	}

	for _, v := range c.Bundles {
		if err := v.Init(); err != nil {
			continue
		}
	}

	c.makeMatcher()

	return c
}

// Init initializes the default catalog with the
// list of messages. The lang tag must parse, otherwise this
// func will panic.
func (l *DefaultLocaleBundle) Init() error {
	tag := language.MustParse(l.LangTag)
	for _, m := range l.Messages {
		if err := message.SetString(tag, m.ID, m.FormattedMessage); err != nil {
			return err
		}
	}

	return nil
}

func (c *defaultMessageCatalog) GetMessage(id string, tag language.Tag, v ...any) string {
	matchedTag, _, _ := c.matcher.Match(tag)
	p := message.NewPrinter(matchedTag)

	result := p.Sprintf(id, v...)
	if result == id && tag != language.English {
		return c.GetMessage(id, language.English, v...)
	}

	return result
}

func (c *defaultMessageCatalog) GetLangFromRequest(r *http.Request) language.Tag {
	lang, _ := r.Cookie("lang")
	accept := r.Header.Get(consts.HeaderAcceptLanguage)
	tag, _ := language.MatchStrings(c.matcher, lang.String(), accept)

	return tag
}

func (c *defaultMessageCatalog) makeMatcher() {
	languages := slices.DeleteFunc(message.DefaultCatalog.Languages(), func(tag language.Tag) bool { return tag == language.English })

	// The first language is what the matcher falls back to.
	c.matcher = language.NewMatcher(append([]language.Tag{language.English}, languages...))
}
