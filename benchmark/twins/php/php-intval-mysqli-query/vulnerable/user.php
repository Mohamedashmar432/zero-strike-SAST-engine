<?php
$db = mysqli_connect("localhost", "app", getenv("DB_PW"), "app");
$id = $_GET['id'];
$res = mysqli_query($db, "SELECT * FROM users WHERE id = " . $id); // zs-expect: CWE-89
