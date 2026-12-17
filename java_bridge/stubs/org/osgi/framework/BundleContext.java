package org.osgi.framework;

import java.util.Dictionary;

public interface BundleContext {
    ServiceReference getServiceReference(String clazz);
    ServiceReference[] getServiceReferences(String clazz, String filter) throws Exception;
    Object getService(ServiceReference reference);
    ServiceRegistration registerService(String clazz, Object service, Dictionary properties);
}
