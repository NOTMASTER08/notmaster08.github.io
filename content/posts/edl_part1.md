---
title: "Pwning an 8 year old phone for fun and profit(n't): Part 1 of ?"
date: 2026-12-21
summary: "AKA How I tortured myself for 3 weeks straight just to get scuffed binary loading to work"
---
# Disclamer
LLMs were used extensively for reverse engineering, and to a lesser extent for coughing up "documentation" for proprietary MMIO and debugging. All code and the blogpost itself are written by yours truly.
# Idea
Several weeks ago, i stumbled on a series of wonderful blogposts by Aleph Security on exploiting EDL in old qualcomm-based phones[^1]<sup>,</sup>[^2]<sup>,</sup>[^3]<sup>,</sup>[^4]<sup>,</sup>[^5] (Recommended reading before continuing with this blogpost).

Looking at the listed phones in Part 1[^1], i noticed quite a few of them were Xiaomi phones, leading to the idea of pulling this off on my Xiaomi Redmi 8(Released October 2019). My initial goal was to simply replicate this research, but after getting deeper into it i also got curious about how this phone handles bootloader lock status(which is not a simple devcfg edit), alongside pulling off an EDL attack on a locked phone without having to open it up.

# Recon

First things first, i proceeded to download whatever the latest firmware image for the phone was, which contained it's firehose programmer alongside the OEM partitions, the firehose binary also happened to be an ARMv5 elf, which is promising as this means it's an AArch32 loader.

Normally, to reboot the phone into EDL you need to open it up and short some testpoints, however, because my phone was already unlocked i could opt for `fastboot oem edl` instead(Otherwise it requires a a signature from Xiaomi, which i found out later through reverse engineering ABOOT). I also had the option of `adb reboot edl` since i happened to be running LineageOS, whose kernel doesn't disable rebooting into edl, which would come in handy for slightly faster early debugging. Given the fact that this phone's firmware will not be receiving further updates, this opens up the possibility of using an n-day exploit to force reboot the phone into edl on a locked bootloader without opening it up, which i might revisit in a later part of this series.

Considering that firehorse[^6] is not only python2, but also relies on windows tooling, i proceeded to scour xda and stumbled upon Bjoern Kerler's edl tools[^7], which proved to be more than just a useful(if buggy) edl library for linux. Running `edl.py` for the first time revealed the fact that the firehose loader for my phone did in fact *require authentication*, but luckily for me it happened to be vulnerable to a sort-of replay attack. The principle behind the replay attack was simple, to authenticate you neeed to first receive a randomized token, which is then later signed by Xiaomi's private key, sent back to the device and verified. However the programmer for this device allowed you to send a signed key back without initializing the token, allowing a replay-like attack to function. Oh, and would you look at that, peek/poke are exposed and functioning.

# Initial success

As discussed in Part 3[^3] of the Aleph Security blogposts, getting code execution with peek/poke is relatively easy. In my case i decided to simply write my payload to a RWX region i found, and override the saved LR inside of the main firehose loop.

```c
void __noreturn fh_main_loop()
{
  int v0; // r4

  v0 = 0;
  sub_80553B0();
  while ( 1 )
  {
    do
      fh_usb_xml_rx_loop(); // LR hijack here
    while ( v0 != 0 );
    v0 = 1;
    fh_log_printf(fmt: "logbuf@0x%08X fh@0x%08X", &unk_807EDA0, fh_rx_buf);
  }
}
```

Now, because i like to torture myself, i decided it was a *great* idea to write my device code in Zig(code available at [^8], this part covers `src/bootstrap.zig`). I mainly chose it due to it's seemless interoparibility with C code and it's rich freestanding-compatible standard library. First thing i tried to do was to just hang the phone once it reaches my code, which was easy to do.

```zig
export fn _start() linksection("._start") callconv(.naked) noreturn {
    asm volatile ("b ." ::: .{ .memory = true });
}
```

And hurray, it did indeed hang the phone, instead of crashing. This was not representative of most of my time with this project

# Pain

The only real "debugging" i had at first was just crash/no-crash, with each reboot taking up to a minute or more due to waiting on the phone to boot so i can issue `adb reboot edl`. Understandably, that fucking sucked, so i went looking for *anything* that would help. To aid in my search, i dug up the kernel sources released by xiaomi for my device[^9], as well as extracted the DT blob from the device with magiskboot[^10]. 

After poking around for a bit in reversed PBL code, i noticed that rebooting to EDL was governed by a byte that looked to be *persistent across a reset*, which led me to the idea of looking for SRAM or other such reset-resistant areas of memory to store debug logs in. After looking around myself and asking whichever LLM i decided to torture that day, i stumbled upon the IMEM area. Nice, some sort of logging secured. It wasn't as simple as just dumping data in there, however, because for one that area is used by the linux kernel for *something*, so it's not entirely free, but it was relatively easy to just overwrite it with a known value, and then check what remains intact after a power cycle to android and back. 

In the middle of this research, while i was trying to get my debug logging code to work, i ran into the weirdest issue yet. Uploading code worked, when verifying it with peek it all matched, jumping to it worked, it executed however many instructions and then it just crashed/hung, for an unkown reason. After banging my head against the wall for several hours, it dawned on me: The code was uploading just fine, but the instruction cache *was not invalidated*, so i was executing stale instruction cache data. This led to me putting an entire self-modifying code cache-flush sequence in the very beginning of my bootstrap code(adapted to AAarch32)[^11], turns out reading documentation actually helps.

That's great and all, but this still doesn't help against hangs, and unfortunately a power cycle from the power button hard reset does indeed reset IMEM SRAM, i did later get the idea of setting up a watchdog to prevent that, but let's leave that for a later blogpost as it came with it's own set of esoteric bullshit.

I experimented with getting crashes to reboot back to edl instead of normal boot as well, which would *significantly* reduce the dead time for each attempt, however i just *could not* get it to work. Except for when i just found the exact function i needed sitting around in the programmer code, i have no fucking idea why my own code didn't work, but i could just call the function so yay me.

First item on the agenda was to get better debug output from inide zig itself. That means stack traces, and that means DWARF parsing. But uh-oh, dwarf debugging info even for the smallest binary(ReleaseFast) was so huge that the binary simply didn't fit in the rwx area that i chose, a 2-stage exploit is required.

# Definition of Insanity

> Insanity is doing the exact same fucking thing over and over again, expecting shit to change. That is crazy.
>
> Vass Montenegro

This is what it felt like to debug the second-stage loading code. In theory it was dead simple:
1. Hook into usb rx code
2. Find magic value
3. Take over usb to load binary in
4. Jump to binary

Life, however, is never that simple. Step 1 was easy, i just hooked into `fh_rx_complete_cb`
```c
int __fastcall fh_rx_complete_cb(unsigned int length, int error)
{
  sub_802A2E0(fmt: "cback %d err %d", length, error);
  fh_io_error = error;
  if ( error != 0 )
  {
    fh_rx_len = 0;
    ++fh_rx_err_count;
  }
  else
  {
    fh_rx_len = length;
    ++fh_rx_ok_count;
  }
  fh_rx_total += length;
  fh_rx_done = 1;
  return 1;
}
```

I already knew about the cache pitfalls, so it was easy to just do a little magic to make this function jump to my hook first. The pain started with Step 2. The programmer uses a 1MiB double buffer for usb rx.

```zig
const fh_rx_buf = @as(*[2]*[1 << 20]u8, @ptrFromInt(0x0807BC08));
const fh_rx_buf_idx = @as(*u32, @ptrFromInt(0x0807CD4C)).*;
var buf = fh_rx_buf[fh_rx_buf_idx];

const magic = "SHELLCODE_MAGIC_TRANSFER";
if (length < magic.len) {
    return length;
}
if (std.mem.find(u8, buf, magic)) |pos| {
    //...
}
```

This looks like perfectly valid code, right? Nothing at all suggests that this would crash. Except it does, and i had no idea why for the longest time. But no matter, replacing it with a primitive memcmp implementation "fixed" the issue so i just chalked it up to a weird zig bug(Spoiler: it was not), moving on to the next step.

Step 3 was debugging hell. The usb receive code worked, even with the weird reentrancy i could just do some bit twiddling and receive packets fine, but i couldn't just overload the usb controller, i wanted to make sure each packet was acknowledged, and so i tried to do that. I found `fh_usb_transmit`, i called it, and nothing. I recieved back null bytes. But not just a random amount of null bytes, or a single null byte, no, i received length amount of null bytes. And what's worse the crashes were back, and they happened with *any* string processing function. I was at a loss.

I looked through everything, i had debug prints at every second line of code, i double checked everything, i even debug printed the ACK message itself to make sure it was loaded right. I checked the exchange in wireshark. I also knew that `fh_usb_transmit` was the right function, after all if i sent too many byes then right before returning, `usb_read_exact`(the function i use to read packets in my hook) used `fh_log_printf` which *itself* called `fh_usb_transmit`  to complain and it *worked*. But for some *ungodly* reason printing from *my* buffer *didn't* work.

# Epiphany

After spending a literal week on this problem, the only variable left was the specific buffer i was using. After asking yet another similar-but-not-the-same question to whatever LLM decided to torture *that* day, i found out that the rwx region i was writing my bootstrap binary to, was in L2 lockdown cache memory(for people more familiar with x86, this is the same as Cache-as-RAM). And the usb controller couldn't DMA from L2 cache.

My first instinct was to go ahead and reuse the rx buffer, as i know that buffer is accessible by DMA. But the string operation crash was back, and at that point i was sick of this esoteric bug. I managed to setup a minimal VBAR for data aborts and undefined instructions(to debug hangs and crashes respectively). Turns out it was crashing due to an alignment problem, but alignment checks were off, that made no sense, and this is where RTFM strikes back. The memory region where the rx buffer was located is marked as *Device* memory not *Normal* memory, which means it's still subject to alignment checks. So in the end the solution really *was* to just use primitive memcpy/memcmp/etc.

After i finally figured all of that out, i went ahead and finished up the loading code, made sure it verified itself with a sha256 hash(to avoid issues similar to the "binary too big" issues i had with my bootstrap code), and this is where i'm going to wrap up Part 1 of my series.

# What next?

Now that i have my scuffed first stage loader done, and i can load arbitrarily big binaries into memory, my next step is to get back to the initial goal of getting proper debugging output out of zig(proper stack traces and symbols with DWARF, proper VBAR, implement a debugger similar to firehorse's, maybe even extract DWARF data out of IDA so i can get stack traces when debugging the boot chain).

[^1]: https://alephsecurity.com/2018/01/22/qualcomm-edl-1
[^2]: https://alephsecurity.com/2018/01/22/qualcomm-edl-2
[^3]: https://alephsecurity.com/2018/01/22/qualcomm-edl-3
[^4]: https://alephsecurity.com/2018/01/22/qualcomm-edl-4
[^5]: https://alephsecurity.com/2018/01/22/qualcomm-edl-5
[^6]: https://github.com/alephsecurity/firehorse
[^7]: https://github.com/bkerler/edl
[^8]: https://github.com/NOTMASTER08/zig_shellcode
[^9]: https://github.com/MiCode/Xiaomi_Kernel_OpenSource/tree/olive-q-oss
[^10]: https://github.com/topjohnwu/Magisk
[^11]: https://developer.arm.com/community/arm-community-blogs/b/architectures-and-processors-blog/posts/caches-self-modifying-code-implementing-clear-cache
