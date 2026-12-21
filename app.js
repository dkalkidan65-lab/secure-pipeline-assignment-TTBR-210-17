const { exec } = require("child_process");

function runUserInput(input) {
  eval(input);
  exec("echo " + input);
}

module.exports = runUserInput;
