<?php
$db = mysqli_connect("localhost", "app", getenv("DB_PW"), "app");
$res = mysqli_query($db, "SELECT * FROM items WHERE name = '" . $_GET['q'] . "'"); // zs-expect: CWE-89
