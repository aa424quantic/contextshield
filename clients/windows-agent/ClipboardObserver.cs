using System.Diagnostics;
using System.Runtime.InteropServices;
using ContextShield.Core;

namespace ContextShield.Agent;
public sealed class ClipboardObserver : NativeWindow, IDisposable {
    [DllImport("user32.dll")] static extern bool AddClipboardFormatListener(IntPtr window);
    [DllImport("user32.dll")] static extern bool RemoveClipboardFormatListener(IntPtr window);
    [DllImport("user32.dll")] static extern IntPtr GetClipboardOwner();
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr window, out uint process);
    [DllImport("user32.dll")] public static extern uint GetClipboardSequenceNumber();
    public ClipboardObserver() { CreateHandle(new CreateParams { Caption = "ContextShield clipboard observer", Parent = new IntPtr(-3) }); if (!AddClipboardFormatListener(Handle)) throw new InvalidOperationException("Clipboard listener unavailable"); }
    protected override void WndProc(ref Message m) {
        if(m.Msg == 0x031D) {
            // Clear first, including non-text changes and clipboard access failures.
            State.Write<ClipboardRecord?>("clipboard.bin", null);
            try {
                var sequence = GetClipboardSequenceNumber();
                if(Clipboard.ContainsText()) {
                    var owner = GetClipboardOwner(); GetWindowThreadProcessId(owner,out var pid);
                    var process = pid == 0 ? "unknown" : Process.GetProcessById((int)pid).ProcessName.ToLowerInvariant();
                    var application = process switch { "winword" => "word", "notepad" => "notepad", "excel" => "excel", "code" => "code", "powershell" or "pwsh" or "windowsterminal" or "cmd" => "powershell", "chrome" or "msedge" or "firefox" => "browser", _ => "unknown" };
                    var text = Clipboard.GetText();
                    if(text.Length <= Engine.MaxText && sequence == GetClipboardSequenceNumber()) State.Write("clipboard.bin",new ClipboardRecord(sequence,State.Fingerprint(text),DateTimeOffset.UtcNow,new Source(application, application == "unknown" ? Confidence.UNKNOWN : Confidence.INFERRED)));
                }
            } catch(Exception e) when(e is ExternalException or ArgumentException or InvalidOperationException) { }
        }
        base.WndProc(ref m);
    }
    public void Dispose() { RemoveClipboardFormatListener(Handle); DestroyHandle(); State.Write<ClipboardRecord?>("clipboard.bin",null); }
}
