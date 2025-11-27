def SHA256(message):
    
    if not message:
        return
    
    import math
    import numpy as np
    
    ## -- helper functions -- ##
    def rotr(x, n):
        """Rotate right: shift x right by n bits with wraparound"""
        return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF

    def shr(x, n):
        """Shift right: shift x right by n bits"""
        return x >> n
    
    ## -- find first 64 prime numbers -- ##
    primes = []
    for i in range(2, 312):
        notprime = 0
        for p in primes:
            if p*p > i:
                break
            elif i % p == 0:
                notprime = 1
                break
        if notprime == 0:
            primes.append(i)
        
    ## -- initialize hash values H0..H7 -- ##
    hash_values = []
    for i in range(8):
        fractional_part = math.sqrt(primes[i]) % 1
        num = int(fractional_part * 2**32)
        hash_values.append(num)
    
    ## -- initialize round constants K0..K63 -- ##
    round_constants = []
    for i in range(len(primes)):
        fractional_part = (primes[i] ** (1/3)) % 1
        num = int(fractional_part * 2**32)
        round_constants.append(num)
        
    ## -- pre-processing: convert message to bits and pad -- ##
    message_bytes = message.encode('utf-8')
    message_bits = ''.join(f'{byte:08b}' for byte in message_bytes)
    L = len(message_bits)
    
    padded_bits = message_bits + '1'
    
    # append 0s until length is 448 mod 512
    k = 0
    while True:
        if (L + 1 + k + 64) % 512 == 0:
            break
        else:
            k += 1
            padded_bits += '0'
    
    # append 64-bit representation of original length
    length_bits = f'{L:064b}'
    padded_bits += length_bits
        
    ## -- process message in 512-bit chunks -- ##
    num_chunks = len(padded_bits) // 512
    W = np.zeros(64, dtype=np.uint32)  # message schedule array

    for chunk_idx in range(num_chunks):
        chunk_bits = padded_bits[chunk_idx*512:(chunk_idx+1)*512]

        # fill first 16 words W[0..15] from chunk
        for j in range(16):
            word_bits = chunk_bits[j*32:(j+1)*32]
            W[j] = int(word_bits, 2)

        # extend W[16..63]
        for i in range(16, 64):
            s0 = rotr(W[i-15], 7) ^ rotr(W[i-15], 18) ^ shr(W[i-15], 3)
            s1 = rotr(W[i-2], 17) ^ rotr(W[i-2], 19) ^ shr(W[i-2], 10)
            W[i] = (W[i-16] + s0 + W[i-7] + s1) & 0xFFFFFFFF
        
        ## -- initialize working variables for this chunk -- ##
        a, b, c, d, e, f, g, h_var = hash_values

        # main loop: 64 rounds
        for i in range(64):
            S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)
            ch = (e & f) ^ ((~e) & g)
            temp1 = (h_var + S1 + ch + round_constants[i] + W[i]) & 0xFFFFFFFF

            S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)
            maj = (a & b) ^ (a & c) ^ (b & c)
            temp2 = (S0 + maj) & 0xFFFFFFFF

            # update working variables
            h_var = g
            g = f
            f = e
            e = (d + temp1) & 0xFFFFFFFF
            d = c
            c = b
            b = a
            a = (temp1 + temp2) & 0xFFFFFFFF

        # add this chunk's hash to cumulative hash values
        hash_values[0] = (hash_values[0] + a) & 0xFFFFFFFF
        hash_values[1] = (hash_values[1] + b) & 0xFFFFFFFF
        hash_values[2] = (hash_values[2] + c) & 0xFFFFFFFF
        hash_values[3] = (hash_values[3] + d) & 0xFFFFFFFF
        hash_values[4] = (hash_values[4] + e) & 0xFFFFFFFF
        hash_values[5] = (hash_values[5] + f) & 0xFFFFFFFF
        hash_values[6] = (hash_values[6] + g) & 0xFFFFFFFF
        hash_values[7] = (hash_values[7] + h_var) & 0xFFFFFFFF

    ## -- produce final hexadecimal digest -- ##
    digest = ''.join(f'{x:08x}' for x in hash_values)
    return digest
