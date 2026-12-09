package com.example.dao;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;

public class BaseDao {
    protected Connection conn;

    public ResultSet exec(String id) throws Exception {
        Statement stmt = conn.createStatement();
        return stmt.executeQuery("SELECT * FROM users WHERE id = " + id);  // zs-expect: CWE-89
    }
}
