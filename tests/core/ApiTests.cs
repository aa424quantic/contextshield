using System.Net;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.Hosting;
using Xunit;
namespace ContextShield.Tests;
[Collection("server")]
public class ApiTests {
    [Fact] public async Task AnonymousAndEndpointCredentialsCannotAdminister() {
        Environment.SetEnvironmentVariable("CONTEXTSHIELD_DATA",Path.Combine(Path.GetTempPath(),"contextshield-tests-"+Guid.NewGuid()));
        await using var factory=new WebApplicationFactory<Program>().WithWebHostBuilder(b=>b.UseEnvironment("Development")); using var client=factory.CreateClient();
        Assert.Equal(HttpStatusCode.OK,(await client.GetAsync("/health")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized,(await client.GetAsync("/api/policies")).StatusCode);
        client.DefaultRequestHeaders.Authorization=new("Bearer","synthetic-endpoint-token");
        Assert.Equal(HttpStatusCode.Unauthorized,(await client.GetAsync("/api/devices")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden,(await client.PostAsync("/api/policies",new StringContent("{}"))).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized,(await client.GetAsync("/endpoint/policy")).StatusCode);
    }
}
