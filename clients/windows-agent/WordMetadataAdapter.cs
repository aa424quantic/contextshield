using System.Runtime.InteropServices;
using ContextShield.Core;
using Microsoft.CSharp.RuntimeBinder;
namespace ContextShield.Agent;
// Explicit user-invoked metadata lookup. Never used as copied-payload provenance.
public sealed class WordMetadataAdapter : IDocumentMetadataAdapter {
    [DllImport("ole32.dll",CharSet=CharSet.Unicode,PreserveSig=false)] static extern void CLSIDFromProgID(string progId,out Guid clsid);
    [DllImport("oleaut32.dll",PreserveSig=false)] static extern void GetActiveObject(ref Guid clsid,IntPtr reserved,[MarshalAs(UnmanagedType.IUnknown)] out object value);
    public Task<DocumentContext> Resolve(CancellationToken cancellationToken) {
        cancellationToken.ThrowIfCancellationRequested();
        object? app=null,document=null,sensitivity=null,info=null;
        try {
            CLSIDFromProgID("Word.Application",out var clsid);GetActiveObject(ref clsid,IntPtr.Zero,out app);
            document=((dynamic)app).ActiveDocument;
            string name=((dynamic)document).Name; string path=((dynamic)document).FullName; string? label=null;
            try { sensitivity=((dynamic)document).SensitivityLabel;info=((dynamic)sensitivity).GetLabel();label=((dynamic)info).LabelId; }
            catch(Exception e) when(e is COMException or RuntimeBinderException) { /* Missing/unlicensed label API stays unknown. */ }
            return Task.FromResult(new DocumentContext(null,name,path,string.IsNullOrWhiteSpace(label)?null:label,Confidence.INFERRED,"ActiveDocument metadata only; not linked to a copied payload"));
        } catch(Exception e) when(e is COMException or RuntimeBinderException) {
            return Task.FromResult(new DocumentContext(null,null,null,null,Confidence.UNKNOWN,"Word metadata unavailable; open and authorize Word in this user session"));
        } finally { foreach(var obj in new[]{info,sensitivity,document,app})if(obj!=null && Marshal.IsComObject(obj))Marshal.ReleaseComObject(obj); }
    }
}
