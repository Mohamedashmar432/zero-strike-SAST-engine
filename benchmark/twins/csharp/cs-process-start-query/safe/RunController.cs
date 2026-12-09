using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

public class RunController : Controller
{
    public IActionResult Go()
    {
        string tool = Request.Query["tool"];
        Process.Start("/usr/bin/uptime");
        return Ok(tool);
    }
}
