package com.example.dao;

import org.springframework.stereotype.Repository;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;

@Repository
public class UserDao {
    private Connection conn;

    public ResultSet find(String id) throws Exception {
        Statement stmt = conn.createStatement();
        return stmt.executeQuery("SELECT * FROM users WHERE id = " + id);  // zs-expect: CWE-89
    }
}
