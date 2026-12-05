/**
 * @name Library API value used in a shell command
 * @description A value passed to a public function reaches command execution.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 9.8
 * @precision medium
 * @id vulnflow/py/library-command-injection
 * @tags security external/cwe/cwe-078 library-mode
 */

import python
import semmle.python.dataflow.new.DataFlow
import semmle.python.dataflow.new.TaintTracking
import semmle.python.security.dataflow.CommandInjectionCustomizations
import VulnFlowLibrary

module Config implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) {
    n instanceof LibraryApiParameter and not contractParameter(n, "command")
  }

  predicate isSink(DataFlow::Node n) { n instanceof CommandInjection::Sink }

  predicate isBarrier(DataFlow::Node n) { n instanceof CommandInjection::Sanitizer }
}

module Flow = TaintTracking::Global<Config>;

import Flow::PathGraph

from Flow::PathNode source, Flow::PathNode sink
where Flow::flowPath(source, sink)
select sink.getNode(), source, sink, "Library API value used in a shell command: depends on $@, a parameter of the public API.",
  source.getNode(), "'" + source.getNode().(LibraryApiParameter).getName() + "'"
