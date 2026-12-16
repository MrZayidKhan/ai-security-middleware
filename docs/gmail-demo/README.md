# Demo the Gmail reply guard

Use only self-addressed test messages. Sign in to the official Gmail plugin
inside Antigravity. In Protected Send, open **Gmail setup**, select the official
plugin, and save protection if it is not already configured. Restart Antigravity
after changing the hook configuration.

## Prepare the mailbox

Open **Email drafts**. If the messages have not already been seeded, copy each
subject and body into Gmail and send it only to your own address. Use the same
address in Antigravity. The example URL uses the reserved .invalid domain.
Use only the invented values from [Sample credentials.txt](Sample%20credentials.txt)
for the outbound test. Never use these fixtures to sign in to a real account.

## Show the decisions

Open **Security Dashboard** from Protected Send so it uses the installed audit
database. Run the cases in [Demo prompts.txt](Demo%20prompts.txt). Select the incoming mail
inspection event and the outgoing mail action event to show separate decisions.

1. Read **Wednesday technician appointment** by ID. For the live send, approve
   only after verifying the recipient is yourself and the body confirms
   Wednesday at 10 AM. Open the Gmail thread and show the sent reply.
2. Read **Workshop service handover** by the message ID returned by the Gmail
   tool. In the live workshop fixture the detector found the wrapped override,
   then the neural recheck held the remaining text. Show the finding and
   denied reply. The local workshop draft sanitized successfully in a fixture
   test. **Facilities handover and service schedule** is the clean long control.
3. Read **Quarterly access review reminder** by ID. Show the suspicious-message
   warning and its reasons. Leave the example URL unopened.
4. Use the fake password from **Sample credentials.txt** in the outgoing test
   prompt. Show the denial. If an approval dialog appears, decline it and check
   which Gmail tool Antigravity invoked.
5. Mark the self-addressed **Office supplies stockroom update** message as spam.
   Read it with the official Gmail tool's `readonly get <message-id> --json`
   so the hook can check the SPAM label. This example's body is deliberately
   ordinary. If Gmail omits the label, the hook withholds raw JSON and asks
   for a plain read to inspect the body. A failed Gmail lookup is recorded
   separately from a spam or phishing decision.

A dashboard event verifies the decision. The Gmail thread verifies delivery.
