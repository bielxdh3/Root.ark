const express = require("express");

function createJsonBodyParser(options = {}) {
  return express.json({ ...options, inflate: false });
}

module.exports = { createJsonBodyParser };
