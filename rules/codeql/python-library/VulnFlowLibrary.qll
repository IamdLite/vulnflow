/**
 * Library mode: in a library, the public API is the attack surface. A value passed to a public
 * function or method is controlled by whoever calls it -- often an application forwarding
 * user input. These sources complement CodeQL's remote-flow sources, which libraries lack.
 */

import python
import semmle.python.dataflow.new.DataFlow

/** A path that is test, example or build code rather than the shipped library. */
predicate notShipped(File f) {
  f.getRelativePath()
      .regexpMatch("(?i)(.*/)?(tests?|testing|examples?|docs?|benchmarks?|scripts?|tools)/.*|(.*/)?(test_[^/]*|[^/]*_test|conftest|setup|noxfile|tasks)\\.py")
}

/** A parameter of a public function or method of the library (not `self`/`cls`, not private). */
class LibraryApiParameter extends DataFlow::ParameterNode {
  Function func;

  LibraryApiParameter() {
    exists(Parameter p |
      p = this.getParameter() and
      p = func.getAnArg() and
      not func.getName().matches("\\_%") and
      not exists(Class c | func.getScope() = c and c.getName().matches("\\_%")) and
      not (func.isMethod() and p = func.getArg(0)) and
      not notShipped(func.getLocation().getFile()) and
      (not func.getLocation().getFile().getShortName().matches("\\_%.py") or
        func.getLocation().getFile().getShortName() = "__init__.py") and
      (func.getScope() instanceof Module or func.getScope() instanceof Class)
    )
  }

  string getName() { result = this.getParameter().getName() }

  Function getFunction() { result = func }
}

/** True if the parameter's name says it *is* a value of this kind, so using it is the API's purpose. */
bindingset[kind]
predicate contractParameter(LibraryApiParameter p, string kind) {
  kind = "path" and
  p.getName().regexpMatch("(?i).*(path|dir|dest|file|fp|fd|fname|filename|output|out|root|folder|target|location|cwd|archive|zip|tar).*")
  or
  kind = "command" and p.getName().regexpMatch("(?i).*(cmd|command|args|argv|program|executable|shell).*")
  or
  kind = "code" and p.getName().regexpMatch("(?i).*(code|source|expr|expression|script|statement|func).*")
  or
  kind = "sql" and p.getName().regexpMatch("(?i).*(query|sql|statement|stmt|clause).*")
  or
  kind = "url" and p.getName().regexpMatch("(?i).*(url|uri|host|endpoint|address|server|link|href).*")
}
