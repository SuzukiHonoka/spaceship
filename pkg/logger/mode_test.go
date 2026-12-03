package logger

import (
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestModeSetInvalidPathFallsBackWithoutDeadlock(t *testing.T) {
	oldWriter := log.Writer()
	defer log.SetOutput(oldWriter)

	done := make(chan struct{})
	go func() {
		Mode(t.TempDir()).Set()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Mode.Set deadlocked on invalid log path")
	}
}

func TestModeSetSkipDiscardFileAndDefault(t *testing.T) {
	oldWriter := log.Writer()
	t.Cleanup(func() {
		ModeDefault.Set()
		log.SetOutput(oldWriter)
	})

	ModeSkip.Set()
	ModeDiscard.Set()

	dir := t.TempDir()
	log1 := filepath.Join(dir, "a.log")
	log2 := filepath.Join(dir, "b.log")
	Mode(log1).Set()
	log.Println("entry-one")
	Mode(log2).Set() // rotates & closes log1
	log.Println("entry-two")
	ModeDiscard.Set()

	b1, err := os.ReadFile(log1)
	if err != nil || !strings.Contains(string(b1), "entry-one") {
		t.Fatalf("log1 content = (%q, %v), want entry-one", string(b1), err)
	}
	b2, err := os.ReadFile(log2)
	if err != nil || !strings.Contains(string(b2), "entry-two") {
		t.Fatalf("log2 content = (%q, %v), want entry-two", string(b2), err)
	}
}
