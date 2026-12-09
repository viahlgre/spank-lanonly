#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

SEC("cgroup_skb/egress")
int lanonly(struct __sk_buff *skb)
{
    __u8 version;
    __u32 dst;
    __u8 dst6[16];

    if (bpf_skb_load_bytes(skb, 0, &version, 1))
        return 0;

    // Allow loopback, link-local and ULA and block the rest. Local traffic
    // over IPv6 should keep working while global IPv6 is blocked.

    if ((version >> 4) == 6) {
        if (bpf_skb_load_bytes(skb, 24, dst6, 16))
            return 0;

        // fc00::/7, unique local addresses
        if ((dst6[0] & 0xfe) == 0xfc)
            return 1;

        // fe80::/10, link-local
        if (dst6[0] == 0xfe && (dst6[1] & 0xc0) == 0x80)
            return 1;

        // ::1, loopback
        if (!(dst6[0] | dst6[1] | dst6[2] | dst6[3] | dst6[4] | dst6[5] |
              dst6[6] | dst6[7] | dst6[8] | dst6[9] | dst6[10] | dst6[11] |
              dst6[12] | dst6[13] | dst6[14]) &&
            dst6[15] == 1)
            return 1;

        return 0;
    }

    if ((version >> 4) != 4)
        return 0;

    if (bpf_skb_load_bytes(skb, 16, &dst, 4))
        return 0;

    dst = bpf_ntohl(dst);

    // localhost
    if ((dst & 0xff000000) == 0x7f000000)
        return 1;

    // 10.0.0.0/8
    if ((dst & 0xff000000) == 0x0a000000)
        return 1;

    // 172.16.0.0/12
    if ((dst & 0xfff00000) == 0xac100000)
        return 1;

    // 192.168.0.0/16
    if ((dst & 0xffff0000) == 0xc0a80000)
        return 1;

    return 0;
}

char LICENSE[] SEC("license") = "GPL";
