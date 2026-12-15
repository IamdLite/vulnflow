/**
 * @name Library API value deserialised unsafely
 * @description A value passed to a public function reaches an unsafe deserialiser.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 8.8
 * @precision medium
 * @id vulnflow/py/library-unsafe-deserialization
 * @tags security external/cwe/cwe-502 library-mode
 */

import python
import semmle.python.dataflow.new.DataFlow
import semmle.python.dataflow.new.TaintTracking
import semmle.python.security.dataflow.UnsafeDeserializationCustomizations
import VulnFlowLibrary

module Config implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) {
    n instanceof LibraryApiParameter
  }

  predicate isSink(DataFlow::Node n) { n instanceof UnsafeDeserialization::Sink }

  predicate isBarrier(DataFlow::Node n) { n instanceof UnsafeDeserialization::Sanitizer }
}

module Flow = TaintTracking::Global<Config>;

import Flow::PathGraph

from Flow::PathNode source, Flow::PathNode sink
where Flow::flowPath(source, sink)
select sink.getNode(), source, sink, "Library API value deserialised unsafely: depends on $@, a parameter of the public API.",
  source.getNode(), "'" + source.getNode().(LibraryApiParameter).getName() + "'"
