<?php
$db = mysqli_connect("localhost", "app", getenv("DB_PW"), "app");
$stmt = mysqli_prepare($db, "SELECT * FROM items WHERE name = ?");
mysqli_stmt_bind_param($stmt, "s", $_GET['q']);
mysqli_stmt_execute($stmt);
