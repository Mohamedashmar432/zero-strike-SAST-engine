using System.Data.SqlClient;
using Microsoft.AspNetCore.Mvc;

public class UserController : Controller
{
    public IActionResult Get(SqlConnection conn)
    {
        int id = int.Parse(Request.Query["id"]);
        var cmd = new SqlCommand("SELECT * FROM Users WHERE Id = " + id, conn);
        return Ok(cmd.ExecuteScalar());
    }
}
