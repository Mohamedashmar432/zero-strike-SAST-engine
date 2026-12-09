package com.example.dao;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;

public class JdbcUserRepo implements UserRepo {
    private Connection conn;

    public ResultSet find(String id) throws Exception {
        Statement stmt = conn.createStatement();
        return stmt.executeQuery("SELECT * FROM users WHERE id = " + id);  // zs-expect: CWE-89
    }
}
