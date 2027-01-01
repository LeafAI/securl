package zulip

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
)

// The calls of this file are made for a person who sets securl up, with their own key, and never by the daemon.

// ErrSignIn is a wrong email or password, or an organization where this account has no password.
var ErrSignIn = errors.New("Zulip did not accept the email and password (an account that signs in with Google or GitHub has no password until one is set)")

// SignIn exchanges a person's email and password for a client that acts as them.
func SignIn(ctx context.Context, site, email, password string, o Options) (*Client, error) {
	c, err := New(site, "", "", o)
	if err != nil {
		return nil, err
	}
	b, err := c.do(ctx, http.MethodPost, "/api/v1/fetch_api_key", nil, url.Values{"username": {email}, "password": {password}})
	var limited *RateLimitedError
	switch {
	case errors.Is(err, ErrUnreachable), errors.As(err, &limited):
		return nil, err
	case err != nil:
		return nil, ErrSignIn
	}
	var v struct {
		Key   string `json:"api_key"`
		Email string `json:"email"`
	}
	if json.Unmarshal(b, &v) != nil || v.Key == "" || v.Email == "" {
		return nil, fmt.Errorf("%w: no key in the answer", ErrRefused)
	}
	return New(site, v.Email, v.Key, o)
}

// NewBot is a bot that was just made. It holds its key.
type NewBot struct {
	ID         int64
	Email, Key string
}

// CreateBot makes a generic bot, which can read and write. The call is in Zulip's source and not in its documentation.
func (c *Client) CreateBot(ctx context.Context, fullName, shortName string) (NewBot, error) {
	b, err := c.do(ctx, http.MethodPost, "/api/v1/bots", nil, url.Values{"full_name": {fullName}, "short_name": {shortName}, "bot_type": {"1"}})
	if err != nil {
		return NewBot{}, err
	}
	var made struct {
		ID  int64  `json:"user_id"`
		Key string `json:"api_key"`
	}
	if json.Unmarshal(b, &made) != nil || made.ID == 0 || !ValidAPIKey(made.Key) {
		return NewBot{}, fmt.Errorf("%w: it did not describe the new bot", ErrRefused)
	}
	bot := NewBot{ID: made.ID, Key: made.Key}
	// The answer does not have the bot's email, which only the list of bots says.
	if b, err = c.do(ctx, http.MethodGet, "/api/v1/bots", nil, nil); err != nil {
		return bot, err
	}
	var list struct {
		Bots []struct {
			Email string `json:"username"`
			Key   string `json:"api_key"`
		} `json:"bots"`
	}
	if json.Unmarshal(b, &list) == nil {
		for _, x := range list.Bots {
			if x.Key == made.Key {
				bot.Email = x.Email
				return bot, nil
			}
		}
	}
	return bot, fmt.Errorf("%w: the new bot is not in the list of bots", ErrRefused)
}

// RemoveBot deactivates a bot of this person.
func (c *Client) RemoveBot(ctx context.Context, id int64) error {
	_, err := c.do(ctx, http.MethodDelete, "/api/v1/bots/"+strconv.FormatInt(id, 10), nil, nil)
	return err
}

// CreatePrivateChannel makes a private channel with these members. The name must be new: Zulip joins a channel that exists as it is,
// public or not.
func (c *Client) CreatePrivateChannel(ctx context.Context, name, description string, members ...int64) error {
	subs, err := json.Marshal([]map[string]string{{"name": name, "description": description}})
	if err != nil {
		return err
	}
	ids, err := json.Marshal(members)
	if err != nil {
		return err
	}
	_, err = c.do(ctx, http.MethodPost, "/api/v1/users/me/subscriptions", nil,
		url.Values{"subscriptions": {string(subs)}, "principals": {string(ids)}, "invite_only": {"true"}})
	return err
}
