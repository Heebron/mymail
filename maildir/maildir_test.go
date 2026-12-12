package maildir

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestMailboxPathIsAbsolute(t *testing.T) {
	tempRoot := t.TempDir()
	workingDir, err := filepath.Abs(".")
	if err != nil {
		t.Fatal(err)
	}
	relativeRoot, err := filepath.Rel(workingDir, tempRoot)
	if err != nil {
		t.Fatal(err)
	}
	store, err := New(relativeRoot)
	if err != nil {
		t.Fatal(err)
	}
	path, err := store.MailboxPath("alice")
	if err != nil {
		t.Fatal(err)
	}
	if !filepath.IsAbs(path) {
		t.Fatalf("mailbox path = %q, want absolute path", path)
	}
	want := filepath.Join(tempRoot, "alice", "Maildir")
	if path != want {
		t.Fatalf("mailbox path = %q, want %q", path, want)
	}
}

func TestDeliverListReadAndFlags(t *testing.T) {
	store, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const workers = 32
	want := []byte("From: sender@example.test\r\n\r\nhello\r\n")
	var group sync.WaitGroup
	for i := 0; i < workers; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			if _, err := store.Deliver("alice", want); err != nil {
				t.Errorf("deliver: %v", err)
			}
		}()
	}
	group.Wait()
	messages, err := store.List("alice")
	if err != nil {
		t.Fatal(err)
	}
	if len(messages) != workers {
		t.Fatalf("got %d messages, want %d", len(messages), workers)
	}
	data, err := store.Read(messages[0])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, want) {
		t.Fatalf("message content changed: got %q", data)
	}
	updated, err := store.SetFlags("alice", messages[0], map[byte]bool{'S': true, 'F': true})
	if err != nil {
		t.Fatal(err)
	}
	if !updated.Flags['S'] || !updated.Flags['F'] {
		t.Fatalf("flags not persisted: %#v", updated.Flags)
	}
	if _, err := store.Read(updated); err != nil {
		t.Fatalf("read renamed message: %v", err)
	}
}

func TestDeliverNormalizesMessageLineEndings(t *testing.T) {
	store, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	input := []byte("From: sender@example.test\nSubject: normalized\nbody\n")
	want := []byte("From: sender@example.test\r\nSubject: normalized\r\n\r\nbody\r\n")
	message, err := store.Deliver("alice", input)
	if err != nil {
		t.Fatal(err)
	}
	if message.Size != int64(len(want)) {
		t.Fatalf("stored size = %d, want %d", message.Size, len(want))
	}
	got, err := store.Read(message)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("stored message = %q, want %q", got, want)
	}
}

func TestDeleteFromReportsAlreadyDeletedMessage(t *testing.T) {
	store, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	message, err := store.Deliver("alice", []byte("Subject: delete\r\n\r\nbody\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteFrom("alice", message); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteFrom("alice", message); !os.IsNotExist(err) {
		t.Fatalf("second delete error = %v, want not-exist", err)
	}
}

func TestRejectsMailboxTraversal(t *testing.T) {
	store, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Ensure("../outside"); err != ErrInvalidMailbox {
		t.Fatalf("got %v, want ErrInvalidMailbox", err)
	}
}

func TestFoldersAreListedAndIsolated(t *testing.T) {
	store, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Ensure("alice"); err != nil {
		t.Fatal(err)
	}
	if err := store.Ensure("alice/Projects"); err != nil {
		t.Fatal(err)
	}
	if err := store.Ensure("alice/Archive.2026"); err != nil {
		t.Fatal(err)
	}
	if err := store.Ensure("bob/Projects"); err != nil {
		t.Fatal(err)
	}
	folders, err := store.ListMailboxes("alice")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(folders, ","), "Archive.2026,Projects"; got != want {
		t.Fatalf("folders = %q, want %q", got, want)
	}
	if folders, err := store.ListMailboxes("bob"); err != nil || len(folders) != 1 || folders[0] != "Projects" {
		t.Fatalf("bob folders = %#v, error = %v", folders, err)
	}
	if _, err := store.Deliver("alice/Projects", []byte("Subject: folder\r\n\r\nbody\r\n")); err != nil {
		t.Fatal(err)
	}
	messages, err := store.List("alice/Projects")
	if err != nil {
		t.Fatal(err)
	}
	if len(messages) != 1 {
		t.Fatalf("folder messages = %d, want 1", len(messages))
	}
	if messages, err := store.List("alice"); err != nil || len(messages) != 0 {
		t.Fatalf("INBOX messages = %#v, error = %v", messages, err)
	}
}

func TestRenameMailboxAndNestedFolders(t *testing.T) {
	store, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Ensure("alice/Projects"); err != nil {
		t.Fatal(err)
	}
	if err := store.Ensure("alice/Projects.2026"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Deliver("alice/Projects", []byte("Subject: project\r\n\r\nbody\r\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Deliver("alice/Projects.2026", []byte("Subject: nested\r\n\r\nbody\r\n")); err != nil {
		t.Fatal(err)
	}
	if err := store.RenameMailbox("alice/Projects", "alice/Archive"); err != nil {
		t.Fatal(err)
	}
	if messages, err := store.List("alice/Archive"); err != nil || len(messages) != 1 {
		t.Fatalf("renamed messages = %#v, error = %v", messages, err)
	}
	if messages, err := store.List("alice/Archive.2026"); err != nil || len(messages) != 1 {
		t.Fatalf("renamed nested messages = %#v, error = %v", messages, err)
	}
	folders, err := store.ListMailboxes("alice")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(folders, ",") != "Archive,Archive.2026" {
		t.Fatalf("renamed folders = %q", strings.Join(folders, ","))
	}
}

func TestDeleteMailboxAndNestedFolders(t *testing.T) {
	store, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Ensure("alice/Projects"); err != nil {
		t.Fatal(err)
	}
	if err := store.Ensure("alice/Projects.2026"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Deliver("alice/Projects", []byte("Subject: project\r\n\r\nbody\r\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Deliver("alice/Projects.2026", []byte("Subject: nested\r\n\r\nbody\r\n")); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteMailbox("alice/Projects"); err != nil {
		t.Fatal(err)
	}
	if folders, err := store.ListMailboxes("alice"); err != nil || len(folders) != 0 {
		t.Fatalf("remaining folders = %#v, error = %v", folders, err)
	}
	if err := store.DeleteMailbox("alice"); err != ErrInvalidMailbox {
		t.Fatalf("delete inbox error = %v, want ErrInvalidMailbox", err)
	}
	if err := store.DeleteMailbox("alice/Projects"); !os.IsNotExist(err) {
		t.Fatalf("delete missing mailbox error = %v, want not-exist", err)
	}
}

func TestUIDStatePersistsNextAndValidity(t *testing.T) {
	store, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if exists, err := store.MailboxExists("alice"); err != nil || exists {
		t.Fatalf("new mailbox exists=%t error=%v", exists, err)
	}
	if err := store.Ensure("alice"); err != nil {
		t.Fatal(err)
	}
	validity, next, err := store.UIDState("alice")
	if err != nil || validity == 0 || next != 1 {
		t.Fatalf("initial UID state = (%d, %d), error=%v", validity, next, err)
	}
	if exists, err := store.MailboxExists("alice"); err != nil || !exists {
		t.Fatalf("created mailbox exists=%t error=%v", exists, err)
	}
	message, err := store.Deliver("alice", []byte("Subject: uid state\r\n\r\nbody\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	messages, err := store.List("alice")
	if err != nil || len(messages) != 1 || messages[0].UID != 1 {
		t.Fatalf("listed UID message = %#v error=%v", messages, err)
	}
	_, next, err = store.UIDState("alice")
	if err != nil || next != 2 {
		t.Fatalf("UIDNEXT after append = %d error=%v, want 2", next, err)
	}
	if err := store.DeleteFrom("alice", message); err != nil {
		t.Fatal(err)
	}
	_, next, err = store.UIDState("alice")
	if err != nil || next != 2 {
		t.Fatalf("UIDNEXT after expunge = %d error=%v, want 2", next, err)
	}
}

func TestUIDValidityChangesAfterMailboxRecreation(t *testing.T) {
	store, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Ensure("alice/Projects"); err != nil {
		t.Fatal(err)
	}
	first, _, err := store.UIDState("alice/Projects")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteMailbox("alice/Projects"); err != nil {
		t.Fatal(err)
	}
	if err := store.Ensure("alice/Projects"); err != nil {
		t.Fatal(err)
	}
	second, _, err := store.UIDState("alice/Projects")
	if err != nil {
		t.Fatal(err)
	}
	if first == 0 || second == 0 || first == second {
		t.Fatalf("UIDVALIDITY first=%d second=%d, want a new nonzero value", first, second)
	}
}

func TestLegacyUIDListDefaultsValidityToOne(t *testing.T) {
	store, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Ensure("alice"); err != nil {
		t.Fatal(err)
	}
	mailbox, err := store.MailboxPath("alice")
	if err != nil {
		t.Fatal(err)
	}
	legacy := []byte("next\t42\n1\tmessage-key\n")
	if err := os.WriteFile(filepath.Join(mailbox, uidListFilename), legacy, 0600); err != nil {
		t.Fatal(err)
	}
	validity, next, err := store.UIDState("alice")
	if err != nil || validity != 1 || next != 42 {
		t.Fatalf("legacy UID state = (%d, %d), error=%v", validity, next, err)
	}
	data, err := os.ReadFile(filepath.Join(mailbox, uidListFilename))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(data), "validity\t1\nnext\t42\n") {
		t.Fatalf("migrated UID list = %q", data)
	}
}

func TestUIDExhaustionBumpsValidityAndRenumbers(t *testing.T) {
	store, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Ensure("alice"); err != nil {
		t.Fatal(err)
	}
	first, err := store.Deliver("alice", []byte("Subject: first\r\n\r\nfirst\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	messages, err := store.List("alice")
	if err != nil || len(messages) != 1 {
		t.Fatalf("first messages = %#v error=%v", messages, err)
	}
	validity, _, err := store.UIDState("alice")
	if err != nil {
		t.Fatal(err)
	}
	mailbox, err := store.MailboxPath("alice")
	if err != nil {
		t.Fatal(err)
	}
	uidList := fmt.Sprintf("validity\t%d\nnext\t4294967295\n4294967294\t%s\n", validity, uidKey(first.Filename))
	if err := os.WriteFile(filepath.Join(mailbox, uidListFilename), []byte(uidList), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Deliver("alice", []byte("Subject: second\r\n\r\nsecond\r\n")); err != nil {
		t.Fatal(err)
	}
	messages, err = store.List("alice")
	if err != nil || len(messages) != 2 {
		t.Fatalf("renumbered messages = %#v error=%v", messages, err)
	}
	if messages[0].UID != 1 || messages[1].UID != 2 {
		t.Fatalf("UIDs after exhaustion = %d, %d, want 1, 2", messages[0].UID, messages[1].UID)
	}
	newValidity, next, err := store.UIDState("alice")
	if err != nil || newValidity == validity || next != 3 {
		t.Fatalf("UID state after exhaustion = (%d, %d) error=%v, want new validity and next 3", newValidity, next, err)
	}
}

func TestSetInternalDateUpdatesMailboxTimestamp(t *testing.T) {
	store, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	message, err := store.Deliver("alice", []byte("Subject: dated\r\n\r\nbody\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := time.Date(2026, time.October, 18, 9, 51, 0, 0, time.UTC)
	if _, err := store.SetInternalDate("alice", message, want); err != nil {
		t.Fatal(err)
	}
	messages, err := store.List("alice")
	if err != nil || len(messages) != 1 || !messages[0].InternalDate.Equal(want) {
		t.Fatalf("stored INTERNALDATE = %#v error=%v, want %s", messages, err, want)
	}
}

func TestMailboxExistsDistinguishesMissingFolder(t *testing.T) {
	store, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Ensure("alice"); err != nil {
		t.Fatal(err)
	}
	if exists, err := store.MailboxExists("alice/Missing"); err != nil || exists {
		t.Fatalf("missing folder exists=%t error=%v", exists, err)
	}
	if err := store.Ensure("alice/Present"); err != nil {
		t.Fatal(err)
	}
	if exists, err := store.MailboxExists("alice/Present"); err != nil || !exists {
		t.Fatalf("present folder exists=%t error=%v", exists, err)
	}
}

func TestUIDStateKeepsUIDNextAtMaximumWithoutWrapping(t *testing.T) {
	store, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Ensure("alice"); err != nil {
		t.Fatal(err)
	}
	mailbox, err := store.MailboxPath("alice")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mailbox, uidListFilename), []byte("validity\t1\nnext\t"+strconv.FormatUint(uint64(^uint32(0)), 10)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	_, next, err := store.UIDState("alice")
	if err != nil || next != ^uint32(0) {
		t.Fatalf("maximum UIDNEXT = %d error=%v", next, err)
	}
}
