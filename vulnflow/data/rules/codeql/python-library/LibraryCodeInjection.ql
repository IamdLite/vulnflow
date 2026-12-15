/**
 * @name Library API value evaluated as code
 * @description A value passed to a public function reaches eval/exec.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 9.8
 * @precision medium
 * @id vulnflow/py/library-code-injection
 * @tags security external/cwe/cwe-094 library-mode
 */

import python
import semmle.python.dataflow.new.DataFlow
import semmle.python.dataflow.new.TaintTracking
import semmle.python.security.dataflow.CodeInjectionCustomizations
import VulnFlowLibrary

module Config implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) {
    n instanceof LibraryApiParameter and not contractParameter(n, "code")
  }

  predicate isSink(DataFlow::Node n) { n instanceof CodeInjection::Sink }

  predicate isBarrier(DataFlow::Node n) { n instanceof CodeInjection::Sanitizer }
}

module Flow = TaintTracking::Global<Config>;

import Flow::PathGraph

from Flow::PathNode source, Flow::PathNode sink
where Flow::flowPath(source, sink)
select sink.getNode(), source, sink, "Library API value evaluated as code: depends on $@, a parameter of the public API.",
  source.getNode(), "'" + source.getNode().(LibraryApiParameter).getName() + "'"
