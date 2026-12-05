/*
 * x448.h: the Diffie-Hellman function X448 of RFC 7748. Internal to
 * lightseal, which uses it as the classical leg of its hybrid key
 * encapsulation: the one leg a quantum computer is known to break, kept
 * because it is the one that rests on no lattice (docs/design.md, D2).
 */
#ifndef LIGHTSEAL_X448_H
#define LIGHTSEAL_X448_H

#include <stdint.h>

/* The size of a scalar, of a point's u-coordinate and of the result. */
#define LSL_X448_BYTES 56

/*
 * Write X448(scalar, point) at out: the u-coordinate of the scalar's
 * multiple of the point of Curve448 whose u-coordinate is `point`.
 *
 * The scalar is clamped as RFC 7748 says, and a point of p or more is
 * taken modulo p. The time taken and the memory touched do not depend on
 * the scalar. out may be scalar or point.
 *
 * False when the result is all zeros, which the caller must refuse (RFC
 * 7748, 6.2): it is the result for every scalar when the point is one of
 * small order (lsl_x448_small_order), so it is no secret.
 */
[[nodiscard]] bool lsl_x448(uint8_t out[LSL_X448_BYTES], const uint8_t scalar[LSL_X448_BYTES],
                            const uint8_t point[LSL_X448_BYTES]);

/* Write X448(scalar, 5) at out: the public key of the private key
 * `scalar`. */
void lsl_x448_base(uint8_t out[LSL_X448_BYTES], const uint8_t scalar[LSL_X448_BYTES]);

/*
 * Whether point is one of small order: 0, 1 or p - 1 modulo p, in any of
 * the five ways 56 bytes can say so. For these, and for no other point,
 * X448 gives all zeros whatever the scalar. The point is public, and the
 * time this takes is not kept from depending on it.
 */
[[nodiscard]] bool lsl_x448_small_order(const uint8_t point[LSL_X448_BYTES]);

#endif /* LIGHTSEAL_X448_H */
