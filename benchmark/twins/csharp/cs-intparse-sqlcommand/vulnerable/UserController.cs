using System.Data.SqlClient;
using Microsoft.AspNetCore.Mvc;

public class UserController : Controller
{
    public IActionResult Get(SqlConnection conn)
    {
        string id = Request.Query["id"];
        var cmd = new SqlCommand("SELECT * FROM Users WHERE Id = " + id, conn); // zs-expect: CWE-89
        return Ok(cmd.ExecuteScalar());
    }
}
