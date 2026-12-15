/**
 * @name Library API value parsed as XML with external entities
 * @description A value passed to a public function is parsed by an XML parser that resolves external entities.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 7.5
 * @precision medium
 * @id vulnflow/py/library-xxe
 * @tags security external/cwe/cwe-611 library-mode
 */

import python
import semmle.python.dataflow.new.DataFlow
import semmle.python.dataflow.new.TaintTracking
import semmle.python.security.dataflow.XxeCustomizations
import VulnFlowLibrary

module Config implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) {
    n instanceof LibraryApiParameter
  }

  predicate isSink(DataFlow::Node n) { n instanceof Xxe::Sink }

  predicate isBarrier(DataFlow::Node n) { n instanceof Xxe::Sanitizer }
}

module Flow = TaintTracking::Global<Config>;

import Flow::PathGraph

from Flow::PathNode source, Flow::PathNode sink
where Flow::flowPath(source, sink)
select sink.getNode(), source, sink, "Library API value parsed as XML with external entities: depends on $@, a parameter of the public API.",
  source.getNode(), "'" + source.getNode().(LibraryApiParameter).getName() + "'"
