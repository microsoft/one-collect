using System.Diagnostics.Tracing;
using System.Runtime.CompilerServices;

// Test fixture for one_collect EventSource in-band manifest decoding.
//   EsFixture manifest <path>         write the generated manifest XML
//   EsFixture emit <seconds> [wait]   emit known events (manifest mode + one TraceLogging event);
//                                     with `wait`, start only after a line arrives on stdin
if (args.Length >= 2 && args[0] == "manifest")
{
    string xml = EventSource.GenerateManifest(typeof(TestSource), "OneCollectTest.dll")!;
    File.WriteAllText(args[1], xml, new System.Text.UTF8Encoding(false));
    Console.WriteLine($"wrote {xml.Length} chars, guid {EventSource.GetGuid(typeof(TestSource))}");
    return;
}

if (args.Length >= 2 && args[0] == "emit")
{
    if (args.Length >= 3 && args[2] == "wait")
    {
        if (Console.ReadLine() is null)
        {
            Console.Error.WriteLine("stdin closed before the wait gate was released");
            Environment.Exit(1);
        }
    }
    Emitter.Run(int.Parse(args[1]));
    return;
}

Console.Error.WriteLine("usage: EsFixture manifest <path> | emit <seconds> [wait]");
Environment.Exit(2);

static class Emitter
{
    // Not inlined, so `TestSource.Log` (and the manifest it sends when
    // constructed) is created only when the emit loop starts.
    [MethodImpl(MethodImplOptions.NoInlining)]
    public static void Run(int seconds)
    {
        using var src = TestSource.Log;
        Console.WriteLine($"provider {src.Name} {src.Guid}");
        var deadline = DateTime.UtcNow.AddSeconds(seconds);
        while (DateTime.UtcNow < deadline)
        {
            src.AllScalars(-8, 0xAB, -1600, 0xBEEF, -32000000, 0xDEADBEEF, -6400000000000L, 0x0102030405060708UL, 3.5f, 2.25, true, 'Z');
            src.Strings("hello-inband", "", 1234);
            src.Misc(new Guid("12345678-9abc-def0-1122-334455667788"), new DateTime(2021, 7, 1, 12, 34, 56, DateTimeKind.Utc), new IntPtr(0x1234), TestColor.Green);
            src.Blob(7, new byte[] { 1, 2, 3, 4, 5 }, 9);
            src.Ping();
            src.RequestStart(42);
            src.RequestStop(42);
            src.Versioned(77);
            src.SmallEnums(ByteColor.Blue, ShortLevel.Low, 4321);
            src.Write("MixedTl", new { Value = 4242 });
            Thread.Sleep(200);
        }
    }
}
public enum TestColor { Red = 0, Green = 1, Blue = 2 }

// Enums narrower than 32 bits: the manifest declares them as win:UInt8 /
// win:UInt16, but EventSource writes them as 4-byte integers.
public enum ByteColor : byte { Red = 0, Blue = 200 }
public enum ShortLevel : short { Low = -2, High = 300 }

[EventSource(Name = "OneCollect-Test-InbandManifest")]
public sealed class TestSource : EventSource
{
    public static readonly TestSource Log = new TestSource();

    private TestSource() : base(EventSourceSettings.EtwManifestEventFormat) { }

    public static class Tasks { public const EventTask Request = (EventTask)1; }

    [Event(1, Level = EventLevel.Informational)]
    public void AllScalars(sbyte s8, byte u8, short s16, ushort u16, int s32, uint u32, long s64, ulong u64, float f32, double f64, bool b, char c)
        => WriteEvent(1, s8, u8, s16, u16, s32, u32, s64, u64, f32, f64, b, c);

    [Event(2, Level = EventLevel.Informational)]
    public void Strings(string first, string empty, int after) => WriteEvent(2, first, empty, after);

    [Event(3, Level = EventLevel.Informational)]
    public void Misc(Guid g, DateTime when, IntPtr ptr, TestColor color) => WriteEvent(3, g, when, ptr, color);

    [Event(4, Level = EventLevel.Informational)]
    public void Blob(int before, byte[] data, int after) => WriteEvent(4, before, data, after);

    [Event(5, Level = EventLevel.Informational)]
    public void Ping() => WriteEvent(5);

    [Event(6, Level = EventLevel.Informational, Opcode = EventOpcode.Start, Task = Tasks.Request)]
    public void RequestStart(int requestId) => WriteEvent(6, requestId);

    [Event(7, Level = EventLevel.Informational, Opcode = EventOpcode.Stop, Task = Tasks.Request)]
    public void RequestStop(int requestId) => WriteEvent(7, requestId);

    [Event(8, Level = EventLevel.Informational, Version = 2)]
    public void Versioned(int value) => WriteEvent(8, value);

    [Event(9, Level = EventLevel.Informational)]
    public void SmallEnums(ByteColor color, ShortLevel level, int after) => WriteEvent(9, color, level, after);
}
