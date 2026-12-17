// Optional independent reader. No JavaScript dependency in the Go CLI.
const fs = require("node:fs");
const path = require("node:path");
const { strict: assert } = require("node:assert");
const { Wiregasm } = require("@goodtools/wiregasm");
const load = require("@goodtools/wiregasm/dist/wiregasm.js");
const root = path.resolve(__dirname, "..");
const read = (name) => fs.readFileSync(path.join(root, name));

async function check(withLua) {
  const wg = new Wiregasm();
  await wg.init(
    load,
    {
      locateFile: (file) => require.resolve("@goodtools/wiregasm/dist/" + file),
      printErr: () => {},
      handleStatus: () => {},
    },
    async (lib) => {
      if (withLua)
        lib.FS.writeFile(lib.getPluginsDirectory() + "/efadump.lua", read("wireshark/efadump.lua"));
    },
  );
  function inspect(name, total, filters) {
    const result = wg.load(name, read("examples/" + name));
    assert.equal(result.code, 0, result.error);
    assert.equal(result.summary.packet_count, total);
    for (const [expr, count] of Object.entries(filters)) {
      assert.ok(wg.testFilter(expr).ok, expr);
      const page = wg.frames(expr, 0, 20);
      try {
        assert.equal(page.matched, count, expr);
      } finally {
        page.frames.delete();
      }
    }
    console.log(
      name,
      withLua ? "Lua" : "built-in",
      total,
      "rows,",
      Object.keys(filters).length,
      "checks passed",
    );
  }
  try {
    inspect(
      "efadump-demo.pcapng",
      6,
      withLua
        ? {
            "efadump.pid == 4242": 6,
            'efadump.op == "WRITE"': 2,
            "efadump.retry && efadump.rc == -11": 1,
            'efadump.hmem == "CUDA"': 1,
            "efadump.bytes >= 1048576": 5,
            'efadump.mr == "m18e70"': 2,
            "_ws.malformed || _ws.lua.error": 0,
          }
        : {
            json: 6,
            'json.value.string == "WRITE"': 2,
            'frame.comment contains "RETRY"': 1,
            'json.value.string == "WRITE" && json.value.string == "retry"': 1,
            "_ws.malformed": 0,
          },
    );
    inspect(
      "sockets-loopback.pcapng",
      9,
      withLua
        ? {
            'efadump.op == "CQ"': 4,
            'efadump.op == "WRITE" && efadump.bytes == 48': 1,
            'efadump.provider == "sockets"': 9,
            "_ws.malformed || _ws.lua.error": 0,
          }
        : { json: 9, 'json.value.string == "CQ"': 4, "_ws.malformed": 0 },
    );
  } finally {
    wg.destroy();
  }
}
check(false)
  .then(() => check(true))
  .catch((e) => {
    console.error(e);
    process.exitCode = 1;
  });
