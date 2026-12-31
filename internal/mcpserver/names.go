package mcpserver

// The tools, named for what they act on. A session is what a person's one-time login produces; a site is something
// securl can reach; the vault holds every secret; archery_* are the SQL tools for one product.
//
// Every name that appears in a result's next_tool, in a hint or in the instructions comes from here, so a rename is a
// change to this block and nothing can be left pointing at a tool that no longer exists.
const (
	toolSessionOpen     = "session_open"     // get a session for a site: asks a person to type the credential once
	toolSessionWait     = "session_wait"     // keep waiting for a session that was asked for
	toolSessionList     = "session_list"     // which sites have a session (never the credentials)
	toolSessionClose    = "session_close"    // forget a session
	toolApprovalsStatus = "approvals_status" // when the approvals end and what is approved
	toolApprovalsEnd    = "approvals_end"    // end every approval now
	toolSSHKeyList      = "ssh_key_list"     // the public side of the SSH keys
	toolRequest         = "request"          // send an HTTP request to a site with the session's credentials; they never reach the agent
	toolSiteList        = "site_list"        // which sites securl can reach
	toolDBTargets       = "db_targets"       // the databases the owner has made reachable
	toolDBQuery         = "db_query"         // run one read-only statement on a database
	toolDBExec          = "db_exec"          // change data on a database that takes changes
	toolTelegramTargets = "telegram_targets" // the bots and chats the owner has made reachable
	toolTelegramSend    = "telegram_send"    // say something in a chat
	toolTelegramRead    = "telegram_read"    // read what was said in a chat
	toolRedisTargets    = "redis_targets"    // the Redis servers the owner has made reachable
	toolRedisQuery      = "redis_query"      // run one read command on a Redis server
	toolRedisExec       = "redis_exec"       // change data on a Redis server that takes changes
	toolRocketMQTargets = "rocketmq_targets" // the RocketMQ clusters and topics the owner has made readable
	toolRocketMQRead    = "rocketmq_read"    // read the latest messages of a topic, without consuming them
	toolDingTalkTargets = "dingtalk_targets" // the DingTalk groups the owner has made reachable
	toolDingTalkSend    = "dingtalk_send"    // say something in a DingTalk group
	toolZulipTargets    = "zulip_targets"    // the Zulip servers and channels the owner has made reachable
	toolZulipSend       = "zulip_send"       // say something in a channel, under a topic the agent chooses
	toolZulipRead       = "zulip_read"       // read what was said in a channel
	toolVaultStatus     = "vault_status"
	toolVaultUnlock     = "vault_unlock"

	nextSessionWait = toolSessionWait
	nextArcheryWait = "archery_wait"
	nextVaultUnlock = toolVaultUnlock
)

// The resources an MCP client can read.
const (
	uriSites    = "securl://sites"
	uriSessions = "securl://sessions"
	uriPolicy   = "securl://policy"
)

// Hints are the text of ToolError.Hint that tells an agent which tool to call next.
const (
	archerySessionHint = "Call " + toolSessionOpen + " with force_refresh=true, then retry."
	unlockHintLocked   = "Call " + toolVaultUnlock + ": the user gets a protected link and types the vault passphrase on that page. The agent never sees it."
	unlockHintTyped    = "Ask the user to run `securl unlock` in a terminal and to type the vault passphrase there, then try again. No link can be sent before that."
	unlockHintNone     = "Ask the user to run `securl vault init` once and choose a passphrase of at least 16 characters."
)

// codeTypedUnlock is the error of an unlock that only a person at a terminal can do.
const codeTypedUnlock = "unlock_in_terminal"

// Hints for the request tool.
const (
	noSessionHint      = "There is no session for this site yet. Call " + toolSessionOpen + ": a person types the credential once, then " + toolRequest + " uses it."
	requestExpiredHint = "The site no longer accepts the session. Call " + toolSessionOpen + " with force_refresh=true, then repeat the request."
)
