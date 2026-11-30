using System.Buffers.Binary;
using System.Text;
using ContextShield.Core;

namespace ContextShield.Agent;
internal static class Program {
    [STAThread] static void Main(string[] args) {
        if(args.Contains("--status")) {
            var enrolled=State.Read<Enrollment>("enrollment.bin")!=null;
            var policy=new PolicyClient().Current().GetAwaiter().GetResult();
            Console.WriteLine(Json.Write(new { enrolled, validPolicy=policy!=null, policyVersion=policy?.Version, expiresAt=policy?.ExpiresAt, nativeAiClassifierAvailable=false, coverage="controlled Inspector only" }));
            return;
        }
        if(args.Contains("--status")) {
            var enrolled=State.Read<Enrollment>("enrollment.bin")!=null;
            var policy=new PolicyClient().Current().GetAwaiter().GetResult();
            Console.WriteLine(Json.Write(new { enrolled, validPolicy=policy!=null, policyVersion=policy?.Version, expiresAt=policy?.ExpiresAt, nativeAiClassifierAvailable=false, coverage="controlled Inspector only" }));
            return;
        }
        if(args.Contains("--enroll")) {
            var file = args.ElementAtOrDefault(Array.IndexOf(args,"--enroll")+1) ?? throw new ArgumentException("Enrollment file required");
            var enrollment = Json.Read<Enrollment>(File.ReadAllText(file));
            if(!Uri.TryCreate(enrollment.Server,UriKind.Absolute,out var uri) || (uri.Scheme != "https" && !uri.IsLoopback) || enrollment.Token.Length is < 32 or > 100) throw new ArgumentException("Invalid enrollment");
            using var key = System.Security.Cryptography.RSA.Create(); key.ImportFromPem(enrollment.PublicKey);
            var kid = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(key.ExportSubjectPublicKeyInfo()))[..24]; if(kid != enrollment.KeyId) throw new ArgumentException("Trust anchor mismatch");
            State.Write("enrollment.bin",enrollment); Console.WriteLine("Enrollment stored with Windows DPAPI. Remove the plaintext enrollment file."); return;
        }
        // Chrome passes its extension origin as argv[0]. Installer pins origins in native manifest.
        if(args.Any(a=>a.StartsWith("chrome-extension://",StringComparison.Ordinal)) || args.Contains("--native")) { Native().GetAwaiter().GetResult(); return; }
        ApplicationConfiguration.Initialize();
        using var single = new Mutex(true,"Local\\ContextShieldObserver",out var created); if(!created) return;
        using var observer = new ClipboardObserver(); using var tray = new NotifyIcon { Icon = System.Drawing.SystemIcons.Shield, Text = "ContextShield: controlled demo integration only", Visible = true };
        var menu = new ContextMenuStrip(); menu.Items.Add("Coverage: controlled demo only",null,(_,_)=>MessageBox.Show("Clipboard context is inferred. No verified document integration. Third-party AI sites and file uploads are unprotected.","ContextShield"));
        menu.Items.Add("Inspect active Word metadata locally",null,async (_,_)=>{var context=await new WordMetadataAdapter().Resolve(CancellationToken.None);MessageBox.Show($"{context.Confidence}\n{context.Name ?? "Unavailable"}\n{context.Path ?? "No path"}\nLabel ID: {context.OrganizationLabel ?? "Unavailable"}\n\n{context.Evidence}","Local Word metadata — not copy verification");});
        menu.Items.Add("Exit",null,(_,_)=>Application.Exit()); tray.ContextMenuStrip = menu;
        using var timer = new System.Windows.Forms.Timer { Interval = 30_000 }; bool pending = false;
        timer.Tick += async (_,_) => { if(pending)return; pending=true; try { var p=await new PolicyClient().Current(); tray.Text=p==null?"ContextShield: no valid policy; submissions blocked":$"ContextShield: policy v{p.Version}; demo only"; } finally { pending=false; } }; timer.Start(); Application.Run(); tray.Visible=false;
    }
    static async Task Native() {
        using var input = Console.OpenStandardInput(); using var output = Console.OpenStandardOutput();
        while(true) {
            var prefix = new byte[4]; var first = await input.ReadAsync(prefix.AsMemory(0,1)); if(first == 0) return;
            try { await input.ReadExactlyAsync(prefix.AsMemory(1)); var length=BinaryPrimitives.ReadUInt32LittleEndian(prefix); if(length is 0 or > 300_000) return;
                var bytes=new byte[length]; await input.ReadExactlyAsync(bytes); var request=Json.Read<NativeRequest>(Encoding.UTF8.GetString(bytes));
                if(!Guid.TryParse(request.Id,out _) || request.Type!="inspect" || request.Text == null || request.Text.Length>Engine.MaxText || request.Destination!="http://localhost:5174") throw new ArgumentException("Invalid native message");
                var policy=await new PolicyClient().Current(); var result=Engine.Evaluate(policy,new Inspection(request.Text,request.Destination,State.SourceFor(request.Text),Cloud:request.Cloud)); PolicyClient.Audit(result);
                await Send(output,new { request.Id, result });
            } catch(EndOfStreamException) { return; }
            catch(Exception e) when(e is ArgumentException or System.Text.Json.JsonException or IOException or System.Security.Cryptography.CryptographicException) { await Send(output,new { error="NATIVE_INSPECTION_FAILED" }); }
        }
    }
    static async Task Send(Stream output, object value) { var bytes=Encoding.UTF8.GetBytes(Json.Write(value)); var prefix=new byte[4]; BinaryPrimitives.WriteUInt32LittleEndian(prefix,(uint)bytes.Length); await output.WriteAsync(prefix); await output.WriteAsync(bytes); await output.FlushAsync(); }
}
public record NativeRequest(string Id,string Type,string Text,string Destination,bool Cloud=false);
