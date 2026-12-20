# Capstone.js (vendored)

`capstone.js` and `capstone.wasm` are from the npm package `@alexaltea/capstone-js` 5.0.9
(integrity sha512-9zyms5plb9efC0nAc+PUtlYbQNI7e56spP+SuJKHqQA8pLIZ7vgw+Q2E1i1gwcfwqj9VZiWxF6iX1AJ/Y9HSzA==),
a WebAssembly build of the Capstone disassembler (BSD licence, see LICENSE.txt).

Investigate loads them only when someone clicks "Disassemble the entry point". Bytes are decoded, never run.
