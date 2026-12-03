-- AEMonitor test: classic Apple events, run from Script Editor
--
-- Harmless. It only writes under /tmp/aemonitor-test (removed at the end), sets the
-- volume to what it already is, and every dialog waits for you. It does replace your
-- clipboard with a test string. One copied test file ends up in the Trash.
--
-- Run it in Script Editor with AEMonitor open. The first time, macOS asks to let
-- Script Editor control Finder and System Events: allow it (Don't Allow shows up as
-- "Automation denied (TCC)" instead).
--
-- The log cuts text inside events to 16 characters, so most full command text, and
-- the clone rows, only appear with private data enabled for com.apple.appleevents.
-- View > Logging Privacy compares that with what a stock Mac would record.
-- For AppleScriptObjC bridge calls, see objc_demo.applescript.

set testDir to "/tmp/aemonitor-test"

-- Shell command (syso,exec)
do shell script "mkdir -p " & quoted form of testDir
set dirAlias to (POSIX file testDir) as alias

-- Hidden-answer dialog + Dialog shown (syso,dlog). The reply carries what you type
-- in cleartext, even on a stock Mac: type a throwaway value, not a real password.
set answerRecord to display dialog "AEMonitor test: type any throwaway text (not a real password)." default answer "" with hidden answer buttons {"Continue"} default button 1 giving up after 120
set typed to text returned of answerRecord

-- Download / staging in shell. No network: curl only prints its version.
do shell script "curl --version | head -1"
set decoded to do shell script "echo QUVNb25pdG9yIHRlc3Q= | base64 -d" -- "AEMonitor test"
set scriptPath to testDir & "/hello.sh"
do shell script "printf '#!/bin/sh\\necho hello\\n' > " & quoted form of scriptPath & " && chmod +x " & quoted form of scriptPath

-- Clipboard read (Jons,gClp). Set first, so your real clipboard isn't logged.
set the clipboard to "AEMonitor clipboard test"
set clip to the clipboard

-- Sets volume (aevt,stvl): to the level it already has
try
	set currentVolume to output volume of (get volume settings)
	set volume output volume currentVolume
end try

-- Finder copy / move (core,clon) and Finder delete (core,delo)
do shell script "echo 'AEMonitor test file' > " & quoted form of (testDir & "/source.txt")
set sourceFile to (POSIX file (testDir & "/source.txt")) as alias
tell application "Finder"
	set copiedFile to duplicate sourceFile to dirAlias -- "source copy.txt"
	delete copiedFile -- moves the copy to the Trash
end tell

-- Plain app events with replies (core,getd and core,cnte to System Events)
tell application "System Events"
	set visibleApps to name of every application process whose background only is false
	set loginItemCount to count of login items -- read only
end tell

-- run script (syso,dsct): the script text is the event's direct parameter
set runResult to run script "\"AEMonitor \" & \"run script\""

-- A reply with an error: the shell command fails, AEMonitor shows "error 1"
try
	do shell script "ls /tmp/aemonitor-test/does-not-exist"
end try

-- Optional: Terminal resolves 'do script' on the receiving side. Opens a window.
-- tell application "Terminal" to do script "echo AEMonitor test"

-- Clean up, then a last dialog
do shell script "rm -rf " & quoted form of testDir
display dialog "AEMonitor test done." & return & "Typed " & (count typed) & " characters, decoded \"" & decoded & "\", " & (count visibleApps) & " visible apps." buttons {"OK"} default button 1
