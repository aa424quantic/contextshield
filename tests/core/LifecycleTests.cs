using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using ContextShield.Core;
using ContextShield.Server;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Xunit;
namespace ContextShield.Tests;
[CollectionDefinition("server",DisableParallelization=true)] public class ServerCollection { }
[Collection("server")]
public class LifecycleTests {
    [Fact] public async Task LoginPublishEnrollAcknowledgeUpdateRevokeAndAuditorIsolation() {
        Environment.SetEnvironmentVariable("CONTEXTSHIELD_DATA",Path.Combine(Path.GetTempPath(),"contextshield-lifecycle-"+Guid.NewGuid()));
        await using var factory=new WebApplicationFactory<Program>().WithWebHostBuilder(b=>b.UseEnvironment("Development")); using var client=factory.CreateClient();
        var password=Convert.ToBase64String(RandomNumberGenerator.GetBytes(30));
        using(var scope=factory.Services.CreateScope()) { var db=scope.ServiceProvider.GetRequiredService<Database>(); foreach(var role in new[]{"SuperAdministrator","ReadOnlyAuditor"}) { var admin=new Admin{Id=role,Role=role};admin.Hash=new PasswordHasher<Admin>().HashPassword(admin,password);db.Add(admin); } db.SaveChanges(); }
        client.DefaultRequestHeaders.Add("X-ContextShield","1");
        Assert.Equal(HttpStatusCode.OK,(await client.PostAsJsonAsync("/api/login",new Login("SuperAdministrator",password))).StatusCode);
        var policy=new Policy{UnknownSource=Decision.ALLOW};
        var created=await client.PostAsJsonAsync("/api/policies",policy,Json.Options); created.EnsureSuccessStatusCode(); var row=Json.Read<PolicyRow>(await created.Content.ReadAsStringAsync());
        (await client.PostAsJsonAsync($"/api/policies/{row.Id}/publish",new{})).EnsureSuccessStatusCode();
        var enroll=await client.PostAsJsonAsync("/api/devices",new Enroll("synthetic-device","test")); enroll.EnsureSuccessStatusCode();
        using var doc=System.Text.Json.JsonDocument.Parse(await enroll.Content.ReadAsStringAsync()); var token=doc.RootElement.GetProperty("token").GetString();var id=doc.RootElement.GetProperty("id").GetString(); var keyId=doc.RootElement.GetProperty("keyId").GetString()!;
        using var key=RSA.Create();key.ImportFromPem(doc.RootElement.GetProperty("publicKey").GetString()!);
        using var endpoint=factory.CreateClient();endpoint.DefaultRequestHeaders.Authorization=new("Bearer",token);
        Assert.Equal(HttpStatusCode.Unauthorized,(await endpoint.GetAsync("/api/policies")).StatusCode);
        var signed=Json.Read<SignedPolicy>(await endpoint.GetStringAsync("/endpoint/policy"));var active=PolicySigning.Verify(signed,key,keyId,0,DateTimeOffset.UtcNow);Assert.Equal(1,active.Version);
        (await endpoint.PostAsJsonAsync("/endpoint/ack",new Ack(1))).EnsureSuccessStatusCode();
        (await client.PutAsJsonAsync($"/api/policies/{row.Id}",policy with{UnknownSource=Decision.BLOCK},Json.Options)).EnsureSuccessStatusCode();
        (await client.PostAsJsonAsync($"/api/policies/{row.Id}/publish",new{})).EnsureSuccessStatusCode();
        var newer=PolicySigning.Verify(Json.Read<SignedPolicy>(await endpoint.GetStringAsync("/endpoint/policy")),key,keyId,1,DateTimeOffset.UtcNow);Assert.Equal(2,newer.Version);Assert.Equal(Decision.BLOCK,newer.UnknownSource);
        (await client.PostAsJsonAsync($"/api/devices/{id}/revoke",new{})).EnsureSuccessStatusCode();Assert.Equal(HttpStatusCode.Unauthorized,(await endpoint.GetAsync("/endpoint/policy")).StatusCode);
        (await client.PostAsJsonAsync("/api/logout",new{})).EnsureSuccessStatusCode();
        (await client.PostAsJsonAsync("/api/login",new Login("ReadOnlyAuditor",password))).EnsureSuccessStatusCode();
        Assert.Equal(HttpStatusCode.OK,(await client.GetAsync("/api/policies")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden,(await client.PostAsJsonAsync("/api/policies",policy,Json.Options)).StatusCode);
    }
}
