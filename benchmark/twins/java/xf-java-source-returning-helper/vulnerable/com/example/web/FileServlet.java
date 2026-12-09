package com.example.web;

import com.example.util.Params;
import java.io.File;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class FileServlet extends HttpServlet {
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws Exception {
        File f = new File("/var/data", Params.file(req));  // zs-expect: CWE-22
    }
}
