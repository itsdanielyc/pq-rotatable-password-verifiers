# Vendored AES-256 circuit

`aes_256.txt` is the Bristol Fashion AES-256 circuit (8,832 AND gates,
39,008 XOR gates, 2,826 INV gates; 256 key input wires, 128 plaintext input
wires, 128 output wires), vendored verbatim from

- repository: https://github.com/mkskeller/bristol-fashion (`aes_256.txt`)
- original collection: https://nigelsmart.github.io/MPC-Circuits/
  (AES(k, m) row; the collection the repository mirrors)

Licence: the repository's `License.txt` (BSD-2-clause terms, copied here
verbatim as `License.txt`; the file also asks that commercial use be
reported to the listed address for impact monitoring). Copyright rests
with the University of Bristol and COSIC-KU Leuven as stated there.

Bit order (determined empirically by evaluating the circuit in the clear
against FIPS-197 Appendix C.3 and `cryptography` AES-256): wire offset `i`
of a value carries bit `i` of its big-endian integer, for the key, the
plaintext and the output (whose wires are the last 128 wires, in
increasing order). See `_eval_circuit_plain` in `../gc_poprf.py`.
