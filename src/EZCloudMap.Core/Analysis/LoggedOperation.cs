using System.Text.RegularExpressions;

namespace EZCloudMap.Core.Analysis;

/// One entry in a log, and whether a Sentinel query looks for it. A query can name the whole
/// operation (“roleAssignments/write”), or only the object, with the verb somewhere else or left out.
public class LoggedOperation
{
    private const RegexOptions Options = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;

    private readonly string _objectName;
    private readonly string _verb;
    private readonly List<string> _otherVerbs;

    /// Everything that counts as naming the whole operation.
    public string FullName { get; }

    private LoggedOperation(string objectName, string verb, List<string> otherVerbs, string fullName)
    {
        _objectName = objectName;
        _verb = verb;
        _otherVerbs = otherVerbs;
        FullName = fullName;
    }

    public static LoggedOperation Write(string azureObject)
    {
        return new LoggedOperation(azureObject, "write", ["delete"], azureObject + "/write");
    }

    public static LoggedOperation Delete(string azureObject)
    {
        return new LoggedOperation(azureObject, "delete", ["write"], azureObject + "/delete");
    }

    /// An Entra activity. It only counts when the query names all of it.
    public static LoggedOperation Activity(string activityName)
    {
        return new LoggedOperation("", "", [], activityName);
    }

    /// Rules often look for the words “conditional access policy” alone, to catch every change.
    public static LoggedOperation ConditionalAccess(string verb)
    {
        const string policy = "conditional access policy";
        List<string> otherVerbs = new List<string> { "add", "update", "delete" }.Except([verb]).ToList();
        return new LoggedOperation(policy, verb, otherVerbs, $"{verb} {policy}");
    }

    public bool IsNamedIn(string query)
    {
        return IsFullyNamedIn(query) || IsObjectNamedAloneIn(query) && IsVerbAllowedBy(query);
    }

    /// The parts of a query that decide the answer of IsNamedIn.
    public List<string> KeepDecidingWords(string query)
    {
        List<string> words = [];
        if (IsFullyNamedIn(query))
        {
            words.Add(FullName);
        }
        if (IsObjectNamedAloneIn(query))
        {
            words.Add(_objectName);
            words.AddRange(_otherVerbs.Prepend(_verb).Where(verb => HasWord(query, verb)));
        }
        return words;
    }

    private bool IsFullyNamedIn(string query)
    {
        // “Add service principal” is not “Add service principal credentials”, and “Update application”
        // is not “Update application – Certificates and secrets management”.
        string pattern = @"(?<!\w)" + Regex.Escape(FullName) + @"(?![\w/]| credentials| [–-] )";
        return Regex.IsMatch(query, pattern, Options);
    }

    private bool IsObjectNamedAloneIn(string query)
    {
        return _objectName != ""
            && Regex.IsMatch(query, @"(?<!\w)" + Regex.Escape(_objectName) + @"(?![\w/])", Options);
    }

    private bool IsVerbAllowedBy(string query)
    {
        return HasWord(query, _verb) || !_otherVerbs.Any(verb => HasWord(query, verb));
    }

    private static bool HasWord(string query, string word)
    {
        return Regex.IsMatch(query, $@"(?<!\w){word}(?!\w)", Options);
    }
}
