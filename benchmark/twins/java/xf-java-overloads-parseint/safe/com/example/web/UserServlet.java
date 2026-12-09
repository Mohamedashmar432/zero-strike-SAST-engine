package com.example.web;

import com.example.dao.UserDao;
import com.example.util.Db;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class UserServlet extends HttpServlet {

    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws Exception {
        Db.find(Integer.parseInt(req.getParameter("id")));
    }
}
